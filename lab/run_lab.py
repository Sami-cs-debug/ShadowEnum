#!/usr/bin/env python3
"""Start the pure-Python ShadowEnum local lab (DNS + emulated loopback services).

Usage:
    sudo python3 lab/run_lab.py                 # Linux/Kali (ports 21, 22, 23, 80, 3306)
    python lab/run_lab.py                       # Windows 11
    python3 lab/run_lab.py --port-offset 10000  # Unprivileged Linux banner smoke test

Press Ctrl+C to stop cleanly and close every loopback listener.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import signal
import sys
from pathlib import Path

# Support running directly as `python lab/run_lab.py` without installing `lab` as a package.
_LAB_DIR = Path(__file__).resolve().parent
if str(_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(_LAB_DIR))

from fake_services import FakeServicesCluster, default_lab_services  # noqa: E402
from lab_dns import DEFAULT_ZONE_PATH, LabDNSServer, load_zone  # noqa: E402


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line options for the local lab runner."""
    parser = argparse.ArgumentParser(
        description="Run the ShadowEnum pure-Python loopback lab (zero external exposure)."
    )
    parser.add_argument("--dns-host", default="127.0.0.1", help="Loopback IP for lab DNS")
    parser.add_argument("--dns-port", type=int, default=5353, help="UDP port for lab DNS")
    parser.add_argument(
        "--zone",
        default=str(DEFAULT_ZONE_PATH),
        help="Path to zone.json (default: lab/zone.json)",
    )
    parser.add_argument(
        "--port-offset",
        type=int,
        default=0,
        help="Optional port offset (e.g. 10000) to run without sudo on Linux",
    )
    return parser.parse_args(argv)


async def run_lab(
    dns_host: str = "127.0.0.1",
    dns_port: int = 5353,
    zone_path: str | Path = DEFAULT_ZONE_PATH,
    port_offset: int = 0,
) -> None:
    """Start lab DNS + fake TCP services and wait until interrupted."""
    zone = load_zone(zone_path)
    dns_server = LabDNSServer(zone=zone, host=dns_host, port=dns_port)
    services = FakeServicesCluster(default_lab_services(port_offset=port_offset))

    await dns_server.start()
    try:
        await services.start()
    except PermissionError:
        await dns_server.stop()
        print(
            "\nPermission denied binding privileged ports (< 1024).\n"
            "On Kali/Linux run with sudo:\n"
            "  sudo python3 lab/run_lab.py\n"
            "Or test banners without sudo using --port-offset 10000.\n",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    except Exception:
        await dns_server.stop()
        raise

    print("\n=== ShadowEnum Local Lab Running (Loopback ONLY -- Never 0.0.0.0) ===")
    print(f"  Lab DNS (UDP): {dns_server.host}:{dns_server.bound_port}  (zone: {zone_path})")
    for spec, actual_port in services.bound_endpoints:
        print(
            f"  {spec.subdomain:<22} {spec.host}:{actual_port:<5}  [{spec.name}] {spec.emulated_note}"
        )
    print("  dangling.lab.test      CNAME -> missing-target.unclaimed.lab.test (NXDOMAIN)")
    print("  *.wild.lab.test        wildcard -> 127.0.1.99  (real.wild.lab.test -> 127.0.1.77)")

    print("\n=== Commands to Try in Terminal 2 ===")
    print(
        f"  1) Authorized Nmap + analyzer scan:\n"
        f"     shadowenum -d lab.test --resolver {dns_server.host}:{dns_server.bound_port} "
        f"--wordlist lab/lab_wordlist.txt --no-osint --nmap --confirm-authorized "
        f"--scope lab/scope.txt --format json,csv --output out/"
    )
    print(
        f"  2) Verify consent guard (must exit 2 and send nothing):\n"
        f"     shadowenum -d lab.test --resolver {dns_server.host}:{dns_server.bound_port} "
        f"--wordlist lab/lab_wordlist.txt --no-osint --nmap --scope lab/scope.txt"
    )
    print(
        f"  3) Verify wildcard DNS filtering (keeps only real.wild.lab.test):\n"
        f"     shadowenum -d wild.lab.test --resolver {dns_server.host}:{dns_server.bound_port} "
        f"--wordlist lab/lab_wordlist.txt --no-osint"
    )
    print("\nPress Ctrl+C to stop the lab and close all listeners.\n")

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            # Windows event loops do not support add_signal_handler; KeyboardInterrupt handles Ctrl+C.
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, stop_event.set)

    try:
        await stop_event.wait()
    finally:
        print("\nStopping ShadowEnum local lab...")
        await services.stop()
        await dns_server.stop()
        print("All lab listeners closed cleanly.")


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for `lab/run_lab.py`."""
    args = parse_args(argv)
    try:
        asyncio.run(
            run_lab(
                dns_host=args.dns_host,
                dns_port=args.dns_port,
                zone_path=args.zone,
                port_offset=args.port_offset,
            )
        )
    except KeyboardInterrupt:
        print("\nLab stopped by user.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
