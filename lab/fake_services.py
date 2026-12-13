"""Emulated loopback TCP services with realistic banners for the ShadowEnum local lab.

Safety invariant: EVERY listener refuses to bind to any non-loopback IP address
(never 0.0.0.0 or any external interface). All services are bound exclusively to
127.0.1.x loopback addresses so nothing is ever exposed to the network.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

LOGGER = logging.getLogger("shadowenum.lab.services")

SSH_BANNER = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"
FTP_BANNER = b"220 (vsFTPd 3.0.5)\r\n"
# Minimal Telnet IAC negotiation followed by a clear Debian login prompt.
TELNET_BANNER = (
    b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"
    b"\r\nDebian GNU/Linux 12\r\nlab-telnet login: "
)
MYSQL_VERSION = "5.5.5-10.11.6-MariaDB-0+deb12u1"
TAKEOVER_BODY = b"LAB-UNCLAIMED-RESOURCE\n"
WWW_BODY = b"<!doctype html><html><body><h1>lab.test www (emulated nginx)</h1></body></html>\n"


def assert_loopback_address(host: str) -> str:
    """Enforce that lab service listeners ONLY bind to loopback addresses (127.0.0.0/8 or ::1)."""
    try:
        addr = ipaddress.ip_address(host.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid bind IP address '{host}'.") from exc
    if not addr.is_loopback:
        raise ValueError(
            f"Safety guard: fake_services refuses to bind to non-loopback address '{host}'."
        )
    return str(addr)


def build_mysql_handshake_packet(version: str = MYSQL_VERSION) -> bytes:
    """Build a valid MySQL Protocol v10 initial greeting packet for banner/Nmap -sV detection.

    Packet layout: 3-byte little-endian length + 1-byte sequence number (0x00) +
    protocol version (0x0a) + null-terminated version string + dummy connection ID,
    scramble bytes, capability flags, character set, and status flags.
    """
    ver_bytes = version.encode("ascii", errors="ignore") + b"\x00"
    payload = bytearray()
    payload.append(0x0A)  # Protocol version 10
    payload.extend(ver_bytes)
    payload.extend(struct.pack("<I", 1))  # Dummy connection ID
    payload.extend(b"12345678\x00")  # Auth-plugin-data part 1 (8 bytes) + filler
    payload.extend(struct.pack("<H", 0xF7FF))  # Capability flags (lower 2 bytes)
    payload.append(0x21)  # utf8_general_ci character set
    payload.extend(struct.pack("<H", 0x0002))  # Server status: AUTOCOMMIT
    payload.extend(struct.pack("<H", 0x81FF))  # Capability flags (upper 2 bytes)
    payload.append(21)  # Length of auth-plugin-data
    payload.extend(b"\x00" * 10)  # Reserved zeros
    payload.extend(b"123456789012\x00")  # Auth-plugin-data part 2 (13 bytes)
    payload.extend(b"mysql_native_password\x00")

    length = len(payload)
    header = bytes((length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF, 0x00))
    return header + bytes(payload)


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await writer.wait_closed()
    except OSError:
        pass


async def _handle_ssh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(SSH_BANNER)
        await writer.drain()
        # Wait briefly so Nmap -sV can read the banner and exchange its client version string.
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(reader.read(256), timeout=1.5)
    except OSError:
        pass
    finally:
        await _close_writer(writer)


async def _handle_ftp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(FTP_BANNER)
        await writer.drain()
        for _ in range(4):
            try:
                line = await asyncio.wait_for(reader.readline(), timeout=1.5)
            except asyncio.TimeoutError:
                break
            if not line:
                break
            cmd = line.decode("ascii", errors="ignore").strip().upper()
            if cmd.startswith("QUIT"):
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            if cmd.startswith("SYST"):
                writer.write(b"215 UNIX Type: L8\r\n")
            elif cmd.startswith("HELP"):
                writer.write(b"214-The following commands are recognized.\r\n214 Help OK.\r\n")
            else:
                writer.write(b"530 Please login with USER and PASS.\r\n")
            await writer.drain()
    except OSError:
        pass
    finally:
        await _close_writer(writer)


async def _handle_telnet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(TELNET_BANNER)
        await writer.drain()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(reader.read(256), timeout=1.5)
    except OSError:
        pass
    finally:
        await _close_writer(writer)


async def _handle_mysql(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(build_mysql_handshake_packet())
        await writer.drain()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(reader.read(256), timeout=1.5)
    except OSError:
        pass
    finally:
        await _close_writer(writer)


async def _handle_http_response(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    status_line: bytes,
    server_header: bytes,
    content_type: bytes,
    body: bytes,
) -> None:
    try:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(reader.read(4096), timeout=1.5)
        response = (
            status_line
            + b"\r\n"
            + b"Server: "
            + server_header
            + b"\r\n"
            + b"Content-Type: "
            + content_type
            + b"\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )
        writer.write(response)
        await writer.drain()
    except OSError:
        pass
    finally:
        await _close_writer(writer)


async def _handle_www_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _handle_http_response(
        reader,
        writer,
        status_line=b"HTTP/1.1 200 OK",
        server_header=b"nginx/1.24.0",
        content_type=b"text/html; charset=utf-8",
        body=WWW_BODY,
    )


async def _handle_takeover_http(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    await _handle_http_response(
        reader,
        writer,
        status_line=b"HTTP/1.1 404 Not Found",
        server_header=b"lab-takeover-sim/1.0",
        content_type=b"text/plain; charset=utf-8",
        body=TAKEOVER_BODY,
    )


HandlerFn = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]

_HANDLERS: dict[str, HandlerFn] = {
    "ssh": _handle_ssh,
    "http": _handle_www_http,
    "ftp": _handle_ftp,
    "telnet": _handle_telnet,
    "mysql": _handle_mysql,
    "takeover_http": _handle_takeover_http,
}


@dataclass(frozen=True)
class ServiceSpec:
    """Definition of one emulated loopback service in the local lab."""

    name: str
    subdomain: str
    host: str
    port: int
    handler_kind: str
    emulated_note: str


def default_lab_services(port_offset: int = 0) -> list[ServiceSpec]:
    """Return the 6 default emulated loopback services (all bound to 127.0.1.x)."""
    return [
        ServiceSpec(
            name="ssh",
            subdomain="ssh.lab.test",
            host="127.0.1.10",
            port=22 + port_offset,
            handler_kind="ssh",
            emulated_note="Emulated OpenSSH 9.2p1 banner",
        ),
        ServiceSpec(
            name="http",
            subdomain="www.lab.test",
            host="127.0.1.11",
            port=80 + port_offset,
            handler_kind="http",
            emulated_note="Emulated nginx/1.24.0 HTTP-only (no 443)",
        ),
        ServiceSpec(
            name="ftp",
            subdomain="ftp.lab.test",
            host="127.0.1.12",
            port=21 + port_offset,
            handler_kind="ftp",
            emulated_note="Emulated vsFTPd 3.0.5 banner",
        ),
        ServiceSpec(
            name="telnet",
            subdomain="telnet.lab.test",
            host="127.0.1.13",
            port=23 + port_offset,
            handler_kind="telnet",
            emulated_note="Emulated Telnet IAC + login prompt",
        ),
        ServiceSpec(
            name="mysql",
            subdomain="db.lab.test",
            host="127.0.1.14",
            port=3306 + port_offset,
            handler_kind="mysql",
            emulated_note="Emulated MariaDB 10.11.6 MySQL v10 greeting",
        ),
        ServiceSpec(
            name="takeover-http",
            subdomain="takeover.lab.test",
            host="127.0.1.15",
            port=80 + port_offset,
            handler_kind="takeover_http",
            emulated_note="Emulated HTTP 404 returning LAB-UNCLAIMED-RESOURCE",
        ),
    ]


class FakeServicesCluster:
    """Starts and cleanly stops all emulated loopback TCP services."""

    def __init__(self, specs: list[ServiceSpec] | None = None) -> None:
        self.specs = specs if specs is not None else default_lab_services()
        self._servers: list[asyncio.base_events.Server] = []
        self.bound_endpoints: list[tuple[ServiceSpec, int]] = []

    async def start(self) -> None:
        """Bind every configured listener strictly to its loopback IP address."""
        started: list[asyncio.base_events.Server] = []
        bound: list[tuple[ServiceSpec, int]] = []
        try:
            for spec in self.specs:
                safe_host = assert_loopback_address(spec.host)
                handler = _HANDLERS[spec.handler_kind]
                server = await asyncio.start_server(handler, host=safe_host, port=spec.port)
                started.append(server)
                actual_port = (
                    int(server.sockets[0].getsockname()[1]) if server.sockets else spec.port
                )
                bound.append((spec, actual_port))
                LOGGER.info(
                    "Lab service %-13s listening on %s:%d (%s)",
                    spec.name,
                    safe_host,
                    actual_port,
                    spec.emulated_note,
                )
        except Exception:
            for srv in started:
                srv.close()
                await srv.wait_closed()
            raise

        self._servers = started
        self.bound_endpoints = bound

    async def stop(self) -> None:
        """Close every TCP server socket so zero listeners remain after shutdown."""
        for srv in self._servers:
            srv.close()
            await srv.wait_closed()
        self._servers = []
        self.bound_endpoints = []
