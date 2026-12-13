"""Authorized Nmap service-detection module with strict scope and safety guardrails.

Safety guarantees:
- Requires BOTH `--confirm-authorized` and `--scope FILE` before spawning `nmap`.
- Only scans IPs explicitly in scope IPs/CIDRs OR loopback/private addresses.
- Public IPs outside scope (for example third-party CDNs) are skipped and logged
  in `ctx.skipped_targets`.
- Uses `asyncio.create_subprocess_exec` with a fixed allowlist of arguments
  (never `shell=True`, never raw user-supplied arguments).
- Limits concurrency to 3 hosts, enforces a hard timeout with terminate/kill,
  caps XML stdout reads at 5 MB, and sanitizes every untrusted XML string.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import shutil
import xml.etree.ElementTree as ET

from shadowenum.context import ScanContext
from shadowenum.models import Service, SkippedTarget, SourceStatus, sanitize_banner
from shadowenum.scope import enforce_scope_and_consent, is_ip_allowed_for_active_scan
from shadowenum.validation import InvalidInput, validate_positive_int, validate_top_ports

MAX_CONCURRENT_HOSTS = 3
DEFAULT_HOST_TIMEOUT_SECONDS = 120
MAX_XML_BYTES = 5 * 1024 * 1024  # 5 MB safety ceiling on untrusted Nmap XML output
_MAX_STDERR_BYTES = 64 * 1024
# Real Nmap always writes "<!DOCTYPE nmaprun>". Allow exactly that; reject any ENTITY and any other DOCTYPE.
_FORBIDDEN_XML_DECL_RE = re.compile(rb"<!ENTITY\b|<!DOCTYPE(?!\s+nmaprun\s*>)", re.IGNORECASE)


def build_nmap_argv(
    ip: str,
    top_ports: int = 100,
    host_timeout: int = DEFAULT_HOST_TIMEOUT_SECONDS,
    nmap_bin: str = "nmap",
) -> list[str]:
    """Build a strictly allowlisted Nmap argument list for a single validated IP.

    Uses `-sT` (TCP connect scan) so normal use works without root privileges on
    Linux and Windows. Never accepts raw user-supplied flags.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise InvalidInput(f"Refusing to build Nmap command for invalid IP '{ip}'.") from exc

    clean_ports = validate_top_ports(top_ports)
    clean_timeout = validate_positive_int(host_timeout, "host_timeout", max_value=600)

    argv = [
        nmap_bin,
        "-sT",
        "-sV",
        "-Pn",
        "-T3",
        "--top-ports",
        str(clean_ports),
        "-oX",
        "-",
        "--host-timeout",
        f"{clean_timeout}s",
    ]
    if addr.version == 6:
        argv.append("-6")
    argv.append(str(addr))
    return argv


def _clean_xml_text(raw: str | None, max_len: int) -> str:
    """Strip control characters and cap lengths on untrusted XML attributes."""
    if not raw:
        return ""
    return sanitize_banner(raw, max_length=max_len)


def parse_nmap_xml(xml_data: bytes | str) -> dict[str, list[Service]]:
    """Parse Nmap `-oX -` XML output into `{ip_address: [Service, ...]}`.

    Treats every string inside the XML as attacker-controlled untrusted input.
    Rejects XML DOCTYPE/ENTITY declarations before parsing.
    """
    raw_bytes = xml_data.encode("utf-8", errors="replace") if isinstance(xml_data, str) else xml_data
    if len(raw_bytes) > MAX_XML_BYTES:
        raise ValueError(f"Nmap XML exceeds maximum allowed size ({MAX_XML_BYTES} bytes).")
    if not raw_bytes.strip():
        return {}
    if _FORBIDDEN_XML_DECL_RE.search(raw_bytes):
        raise ValueError("Refusing to parse XML containing DOCTYPE or ENTITY declarations.")

    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Nmap XML: {exc}") from exc

    results: dict[str, list[Service]] = {}

    for host_el in root.findall("host"):
        ip_addr: str | None = None
        for addr_el in host_el.findall("address"):
            addr_type = (addr_el.attrib.get("addrtype") or "").lower()
            candidate = (addr_el.attrib.get("addr") or "").strip()
            if addr_type in ("ipv4", "ipv6") and candidate:
                try:
                    ip_addr = str(ipaddress.ip_address(candidate))
                    break
                except ValueError:
                    continue

        if not ip_addr:
            continue

        services = results.setdefault(ip_addr, [])
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            state = _clean_xml_text(
                state_el.attrib.get("state") if state_el is not None else "", 40
            ).lower()
            if state != "open":
                continue

            proto = _clean_xml_text(port_el.attrib.get("protocol"), 10).lower()
            if proto not in ("tcp", "udp"):
                proto = "tcp"

            try:
                port_num = int(port_el.attrib.get("portid", ""))
            except ValueError:
                continue
            if port_num < 1 or port_num > 65535:
                continue

            service_el = port_el.find("service")
            name = ""
            product = ""
            version = ""
            extrainfo = ""
            cpes: list[str] = []

            if service_el is not None:
                name = _clean_xml_text(service_el.attrib.get("name"), 120)
                product = _clean_xml_text(service_el.attrib.get("product"), 160)
                version = _clean_xml_text(service_el.attrib.get("version"), 120)
                extrainfo = _clean_xml_text(service_el.attrib.get("extrainfo"), 200)
                for cpe_el in service_el.findall("cpe"):
                    cpe_val = _clean_xml_text(cpe_el.text, 250)
                    if cpe_val and cpe_val not in cpes:
                        cpes.append(cpe_val)

            banner_text = ""
            for script_el in port_el.findall("script"):
                if script_el.attrib.get("id") == "banner" and script_el.attrib.get("output"):
                    banner_text = _clean_xml_text(script_el.attrib.get("output"), 200)
                    break

            if not banner_text:
                parts = [p for p in (product, version, extrainfo) if p]
                banner_text = sanitize_banner(" ".join(parts))

            # Confidence is high when Nmap -sV detected both product and version.
            confidence = "high" if (product and version) else "medium"

            services.append(
                Service(
                    port=port_num,
                    proto=proto,
                    name=name,
                    product=product,
                    version=version,
                    cpe=cpes,
                    banner=banner_text,
                    source="nmap",
                    state="open",
                    confidence=confidence,
                )
            )

    return results


async def _read_stream_capped(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
) -> tuple[bytes, bool]:
    """Read an async stream up to `max_bytes`; returns `(data, was_truncated)`."""
    if stream is None:
        return b"", False

    chunks: list[bytes] = []
    total = 0
    truncated = False

    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        remaining = max_bytes - total
        if len(chunk) > remaining:
            if remaining > 0:
                chunks.append(chunk[:remaining])
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)

    return b"".join(chunks), truncated


async def _terminate_process(proc: asyncio.subprocess.Process) -> None:
    """Gracefully terminate a subprocess, then escalate to kill if it ignores SIGTERM."""
    if proc.returncode is not None:
        return
    try:
        proc.terminate()
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            return
        await proc.wait()


async def scan_single_ip(
    ip: str,
    top_ports: int = 100,
    host_timeout: int = DEFAULT_HOST_TIMEOUT_SECONDS,
    nmap_bin: str = "nmap",
    hard_timeout: float | None = None,
    max_xml_bytes: int = MAX_XML_BYTES,
) -> tuple[list[Service], str | None]:
    """Run allowlisted Nmap against one IP and return `(services, warning_or_error)`."""
    argv = build_nmap_argv(
        ip=ip,
        top_ports=top_ports,
        host_timeout=host_timeout,
        nmap_bin=nmap_bin,
    )
    normalized_ip = argv[-1]
    effective_timeout = hard_timeout if hard_timeout is not None else float(host_timeout + 15)

    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        (stdout_bytes, stdout_truncated), (stderr_bytes, _) = await asyncio.wait_for(
            asyncio.gather(
                _read_stream_capped(proc.stdout, max_xml_bytes),
                _read_stream_capped(proc.stderr, _MAX_STDERR_BYTES),
            ),
            timeout=effective_timeout,
        )
        if stdout_truncated:
            await _terminate_process(proc)
            return [], f"Nmap XML output for {normalized_ip} exceeded {max_xml_bytes} byte limit."
        await asyncio.wait_for(proc.wait(), timeout=5.0)
    except asyncio.TimeoutError:
        await _terminate_process(proc)
        return [], f"Nmap timed out after {effective_timeout:.0f}s on {normalized_ip}."

    stderr_text = sanitize_banner(stderr_bytes.decode("utf-8", errors="replace"), max_length=200)
    if not stdout_bytes.strip():
        if proc.returncode and proc.returncode != 0:
            return [], f"nmap exited {proc.returncode} on {normalized_ip}: {stderr_text or 'no output'}"
        return [], None

    try:
        parsed = parse_nmap_xml(stdout_bytes)
    except ValueError as exc:
        return [], f"Could not parse Nmap XML for {normalized_ip}: {exc}"

    if normalized_ip in parsed:
        services = parsed[normalized_ip]
    else:
        services = [svc for host_services in parsed.values() for svc in host_services]

    warning = None
    if proc.returncode and proc.returncode != 0:
        warning = (
            f"nmap exited {proc.returncode} on {normalized_ip} (partial results kept): "
            f"{stderr_text or 'unknown error'}"
        )
    return services, warning


async def run(
    ctx: ScanContext,
    nmap_bin: str | None = None,
    max_concurrent_hosts: int = MAX_CONCURRENT_HOSTS,
    host_timeout: int = DEFAULT_HOST_TIMEOUT_SECONDS,
    hard_timeout: float | None = None,
) -> None:
    """Run authorized Nmap service detection on eligible IPs and merge results into `ctx.hosts`."""
    if not ctx.config.use_nmap:
        ctx.sources_status["nmap"] = SourceStatus("skipped", "Nmap scanning not enabled.")
        return

    # Defense in depth: verify active-scan consent and scope before locating/spawning nmap.
    enforce_scope_and_consent(
        target_domain=ctx.config.domain,
        requires_active=True,
        confirm_authorized=ctx.config.confirm_authorized,
        scope=ctx.scope,
    )

    resolved_bin = nmap_bin if nmap_bin is not None else shutil.which("nmap")
    if not resolved_bin:
        msg = (
            "nmap executable not found in PATH. Install Nmap "
            "(and Npcap on Windows) to enable active service detection."
        )
        ctx.log.warning(msg)
        ctx.sources_status["nmap"] = SourceStatus("failed", msg)
        return

    # Map unique resolved IPs back to subdomains, filtering strictly by IP/CIDR or loopback/private.
    eligible_ips: dict[str, list[str]] = {}
    skipped_ips: set[str] = set()

    for fqdn, host in sorted(ctx.hosts.items()):
        for ip_str in host.ips:
            allowed, reason = is_ip_allowed_for_active_scan(ip_str, ctx.scope)
            if allowed:
                eligible_ips.setdefault(ip_str, []).append(fqdn)
            else:
                skipped_ips.add(ip_str)
                ctx.skipped_targets.append(
                    SkippedTarget(target=f"{fqdn} ({ip_str})", reason=reason)
                )

    if not eligible_ips:
        note = "No in-scope or loopback/private IPs available for Nmap."
        if skipped_ips:
            note += f" Skipped {len(skipped_ips)} out-of-scope public IP(s)."
        ctx.sources_status["nmap"] = SourceStatus("skipped", note)
        return

    sem = asyncio.Semaphore(max(1, max_concurrent_hosts))
    scanned_ok = 0
    total_services = 0
    warnings: list[str] = []

    async def _scan_target(ip_str: str, fqdns: list[str]) -> None:
        nonlocal scanned_ok, total_services
        async with sem:
            ctx.log.info("Running Nmap -sT -sV on %s (%s)", ip_str, ", ".join(fqdns))
            services, warning = await scan_single_ip(
                ip=ip_str,
                top_ports=ctx.config.top_ports,
                host_timeout=host_timeout,
                nmap_bin=resolved_bin,
                hard_timeout=hard_timeout,
            )

        if warning:
            ctx.log.warning(warning)
            warnings.append(warning)
        if services or not warning:
            scanned_ok += 1

        for svc in services:
            total_services += 1
            for fqdn in fqdns:
                host = ctx.hosts.get(fqdn)
                if host is not None:
                    host.add_service(svc)

    await asyncio.gather(*[_scan_target(ip_str, fqdns) for ip_str, fqdns in eligible_ips.items()])

    if scanned_ok == 0 and warnings:
        ctx.sources_status["nmap"] = SourceStatus("failed", "; ".join(warnings[:3]))
        return

    summary = (
        f"Scanned {scanned_ok}/{len(eligible_ips)} eligible IP(s) "
        f"(--top-ports {ctx.config.top_ports}); discovered {total_services} open service(s)."
    )
    if skipped_ips:
        summary += f" Skipped {len(skipped_ips)} out-of-scope public IP(s)."
    if warnings:
        summary += f" Warnings: {len(warnings)} host(s) reported issues."

    ctx.sources_status["nmap"] = SourceStatus("ok", summary)
