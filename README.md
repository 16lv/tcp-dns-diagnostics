# tcp-dns-diagnostics

Zero-dependency Python 3.12 CLI and helper module for timing DNS resolution and checking TCP ports in parallel.

## Install

```bash
pip install -e ".[dev]"
```

## Usage

```bash
tcp-dns-diag example.com --ports 80 443 8080 --timeout 2.5 --format text --fail-on-unreachable
```

`--fail-on-unreachable` exits with `1` when any port cannot be reached. Invalid arguments (like bad ports or non-finite timeouts) exit with `2`.

From Python:

```python
from net_diag.diagnostics import build_diagnostic_report

report = build_diagnostic_report("example.com", [80, 443], timeout_seconds=2.5)
print(report["dns"], report["tcp_checks"], report["summary"])
```

## Behaviour

- Accepts IPv4, IPv6 (including bracketed literals), and RFC 1123 hostnames. Trailing root dots on domains are stripped.
- Resolves DNS once per report before spawning `ThreadPoolExecutor` workers for TCP handshakes, so DNS latency isn't repeated or distorted per port.
- Tries each resolved A/AAAA address per port so dual-stack hosts do not fail just because the first address family is unreachable.
- Categorises results as `CONNECTED`, `CONNECTION_REFUSED`, `TIMEOUT`, `SKIPPED_DNS_FAILURE`, or `UNREACHABLE`, with counts rolled up in `summary["status_counts"]`.
- Rejects Python `bool` values passed as ports (`isinstance(True, int)` would otherwise probe port 1).

## Limitations

- Checks TCP reachability only; it does not perform TLS handshakes or verify certificates.
- Does not probe UDP services.

## Tests

The test suite mocks `socket.getaddrinfo` and `socket.create_connection` so it runs offline:

```bash
ruff check .
pytest -v
```
