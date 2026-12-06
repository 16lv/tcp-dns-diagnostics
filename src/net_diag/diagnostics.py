from __future__ import annotations

import argparse
import ipaddress
import json
import math
import re
import socket
import sys
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


@dataclass(frozen=True)
class DnsCheckResult:
    host: str
    resolved: bool
    addresses: list[str]
    elapsed_ms: float
    status: str
    explanation: str


@dataclass(frozen=True)
class TcpProbeResult:
    host: str
    port: int
    reachable: bool
    elapsed_ms: float
    status: str
    explanation: str


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer between 1 and 65535 (got {port!r})")
    return port


def _validate_timeout(timeout_seconds: float) -> float:
    if isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0.0:
        raise ValueError("timeout_seconds must be a positive finite number")
    return float(timeout_seconds)


def validate_host(host: str) -> str:
    cleaned = host.strip()
    if not cleaned:
        raise ValueError("Host must not be empty")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
        if not cleaned:
            raise ValueError("Host must not be empty")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    domain = cleaned.rstrip(".")
    if not domain or not HOSTNAME_RE.match(domain):
        raise ValueError(f"Invalid hostname or IP address: '{host}'")
    return domain


def resolve_dns(host: str) -> DnsCheckResult:
    cleaned = validate_host(host)
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(cleaned, None, type=socket.SOCK_STREAM)
        elapsed = (time.perf_counter() - t0) * 1000.0
        addrs = sorted({str(info[4][0]) for info in infos})
        return DnsCheckResult(
            host=cleaned,
            resolved=True,
            addresses=addrs,
            elapsed_ms=round(elapsed, 2),
            status="RESOLVED",
            explanation=f"Resolved {len(addrs)} address(es) via system resolver.",
        )
    except socket.gaierror as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return DnsCheckResult(
            host=cleaned,
            resolved=False,
            addresses=[],
            elapsed_ms=round(elapsed, 2),
            status="DNS_FAILURE",
            explanation=f"DNS lookup failed ({exc}). Check domain spelling or local DNS resolver.",
        )


def check_tcp_connectivity(
    host: str,
    port: int,
    timeout_seconds: float = 3.0,
) -> TcpProbeResult:
    cleaned = validate_host(host)
    _validate_port(port)
    timeout_seconds = _validate_timeout(timeout_seconds)

    t0 = time.perf_counter()
    try:
        with socket.create_connection((cleaned, port), timeout=timeout_seconds):
            elapsed = (time.perf_counter() - t0) * 1000.0
            return TcpProbeResult(
                host=cleaned,
                port=port,
                reachable=True,
                elapsed_ms=round(elapsed, 2),
                status="CONNECTED",
                explanation=f"TCP three-way handshake succeeded on port {port}.",
            )
    except TimeoutError:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return TcpProbeResult(
            host=cleaned,
            port=port,
            reachable=False,
            elapsed_ms=round(elapsed, 2),
            status="TIMEOUT",
            explanation=(
                f"Connection timed out after {timeout_seconds:.1f}s. "
                "A firewall may be dropping packets or the host is offline."
            ),
        )
    except ConnectionRefusedError:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return TcpProbeResult(
            host=cleaned,
            port=port,
            reachable=False,
            elapsed_ms=round(elapsed, 2),
            status="CONNECTION_REFUSED",
            explanation=(
                f"Host is online and reachable, but no service is listening on TCP port {port} (RST received)."
            ),
        )
    except OSError as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return TcpProbeResult(
            host=cleaned,
            port=port,
            reachable=False,
            elapsed_ms=round(elapsed, 2),
            status="UNREACHABLE",
            explanation=f"Network or routing error: {exc}",
        )


def build_diagnostic_report(
    host: str,
    ports: list[int],
    timeout_seconds: float = 3.0,
) -> dict[str, Any]:
    timeout_seconds = _validate_timeout(timeout_seconds)
    if not ports:
        raise ValueError("ports must contain at least one TCP port")

    unique_ports = [_validate_port(port) for port in dict.fromkeys(ports)]
    dns_result = resolve_dns(host)

    if dns_result.resolved and dns_result.addresses:
        def _probe_port(port: int) -> TcpProbeResult:
            first_failure: TcpProbeResult | None = None
            for address in dns_result.addresses:
                attempt = check_tcp_connectivity(address, port, timeout_seconds=timeout_seconds)
                if attempt.reachable:
                    return attempt
                if first_failure is None:
                    first_failure = attempt
            if first_failure is not None:
                return first_failure
            return TcpProbeResult(
                host=dns_result.host,
                port=port,
                reachable=False,
                elapsed_ms=0.0,
                status="UNREACHABLE",
                explanation="No resolved addresses responded to TCP connect.",
            )

        max_workers = min(len(unique_ports), 16)
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            tcp_results = list(pool.map(_probe_port, unique_ports))
    else:
        tcp_results = [
            TcpProbeResult(
                host=dns_result.host,
                port=port,
                reachable=False,
                elapsed_ms=0.0,
                status="SKIPPED_DNS_FAILURE",
                explanation="Skipped TCP handshake because hostname resolution failed.",
            )
            for port in unique_ports
        ]
    open_count = sum(1 for r in tcp_results if r.reachable)
    status_counts: dict[str, int] = {}
    for result in tcp_results:
        status_counts[result.status] = status_counts.get(result.status, 0) + 1
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "target_host": dns_result.host,
        "dns": asdict(dns_result),
        "tcp_checks": [asdict(r) for r in tcp_results],
        "summary": {
            "total_ports": len(tcp_results),
            "open_ports": open_count,
            "unreachable_ports": len(tcp_results) - open_count,
            "resolved_addresses": len(dns_result.addresses),
            "status_counts": status_counts,
        },
        "note": (
            "TCP handshake checks give a more reliable view of port reachability "
            "than ICMP echo when firewalls filter ping traffic."
        ),
    }


def format_report_text(report: dict[str, Any]) -> str:
    dns = report["dns"]
    summary = report["summary"]
    lines = [
        f"Target: {report['target_host']}",
        f"DNS: {dns['status']} ({dns['elapsed_ms']} ms) -> {', '.join(dns['addresses']) or 'none'}",
        f"Ports: {summary['open_ports']}/{summary['total_ports']} open",
    ]
    for check in report["tcp_checks"]:
        lines.append(
            f"  - TCP {check['port']:<5} {check['status']:<20} ({check['elapsed_ms']} ms) {check['explanation']}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run DNS resolution timing and concurrent TCP port checks."
    )
    parser.add_argument("host", help="Hostname or IPv4/IPv6 address to inspect")
    parser.add_argument(
        "--ports",
        nargs="+",
        type=int,
        default=[80, 443],
        help="TCP ports to check (default: 80 443)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="Socket timeout in seconds per port (default: 3.0)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--fail-on-unreachable",
        action="store_true",
        help="Return exit code 1 if any requested port is unreachable",
    )
    args = parser.parse_args(argv)

    try:
        report = build_diagnostic_report(
            args.host,
            args.ports,
            timeout_seconds=args.timeout,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "text":
        print(format_report_text(report))
    else:
        print(json.dumps(report, indent=2))
    if args.fail_on_unreachable and report["summary"]["unreachable_ports"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
