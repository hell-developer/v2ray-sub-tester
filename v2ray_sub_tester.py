#!/usr/bin/env python3
"""v2ray-sub-tester: parse V2Ray/Xray subscriptions and latency-test servers.

Reads a subscription (base64-encoded or plain links) from a file, a URL,
a raw string argument, or stdin; parses vmess://, vless://, trojan:// and
ss:// links; then measures TCP connect latency for every server
concurrently and prints a sorted table (fastest first).

Standard library only. Requires Python 3.10+.

Exit codes:
    0  at least one server was reachable
    1  no server was reachable (or no valid servers were found)
    2  usage / input error (argparse)
"""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

__version__ = "1.0.0"

SUPPORTED_SCHEMES = ("vmess", "vless", "trojan", "ss")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ServerConfig:
    """One parsed server entry from a subscription."""

    protocol: str
    name: str
    host: str
    port: int
    raw: str = ""


@dataclass(frozen=True)
class TestResult:
    """Latency test outcome for one server (None latency = unreachable)."""

    server: ServerConfig
    latency_ms: Optional[float]

    @property
    def reachable(self) -> bool:
        return self.latency_ms is not None


# ---------------------------------------------------------------------------
# Base64 helpers
# ---------------------------------------------------------------------------

def b64_decode_loose(data: str) -> Optional[str]:
    """Decode base64 tolerantly: standard or urlsafe, padded or not.

    Returns the decoded text, or None if the input is not valid base64.
    """
    cleaned = "".join(data.split())
    if not cleaned:
        return None
    # Normalise urlsafe alphabet to the standard one.
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    # Restore missing padding.
    cleaned += "=" * (-len(cleaned) % 4)
    try:
        decoded = base64.b64decode(cleaned, validate=False)
        return decoded.decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError):
        return None


def extract_link_text(text: str) -> str:
    """Return newline-separated links from a subscription body.

    Accepts either plain links or a base64-encoded subscription body.
    """
    stripped = text.strip()
    if "://" in stripped:
        return stripped
    decoded = b64_decode_loose(stripped)
    if decoded is not None and "://" in decoded:
        return decoded.strip()
    return stripped


# ---------------------------------------------------------------------------
# Link parsing
# ---------------------------------------------------------------------------

def _valid_port(value: object) -> Optional[int]:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _split_host_port(host_port: str) -> Optional[tuple[str, int]]:
    """Split 'host:port' (IPv6-aware) into (host, port)."""
    host_port = host_port.strip()
    if not host_port:
        return None
    if host_port.startswith("["):
        end = host_port.find("]")
        if end == -1 or end + 1 >= len(host_port) or host_port[end + 1] != ":":
            return None
        host = host_port[1:end]
        port = _valid_port(host_port[end + 2:])
    else:
        if ":" not in host_port:
            return None
        host, _, port_str = host_port.rpartition(":")
        port = _valid_port(port_str)
    host = host.strip()
    if not host or port is None:
        return None
    return host, port


def _clean_name(name: str, fallback: str) -> str:
    name = urllib.parse.unquote(name or "").strip()
    return name if name else fallback


def parse_vmess(link: str) -> Optional[ServerConfig]:
    """Parse vmess://<base64 JSON> with ps/add/port/id fields."""
    payload = link[len("vmess://"):]
    decoded = b64_decode_loose(payload)
    if decoded is None:
        return None
    try:
        data = json.loads(decoded)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    host = str(data.get("add", "")).strip()
    port = _valid_port(data.get("port"))
    if not host or port is None:
        return None
    name = _clean_name(str(data.get("ps", "")), f"{host}:{port}")
    return ServerConfig(protocol="vmess", name=name, host=host, port=port, raw=link)


def _parse_userinfo_link(link: str, protocol: str) -> Optional[ServerConfig]:
    """Parse '<scheme>://<userinfo>@<host>:<port>?<query>#<name>' links.

    Used for vless:// (userinfo = UUID) and trojan:// (userinfo = password).
    """
    try:
        parsed = urllib.parse.urlparse(link)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not host or port is None or _valid_port(port) is None:
        return None
    name = _clean_name(parsed.fragment, f"{host}:{port}")
    return ServerConfig(protocol=protocol, name=name, host=host, port=port, raw=link)


def parse_vless(link: str) -> Optional[ServerConfig]:
    return _parse_userinfo_link(link, "vless")


def parse_trojan(link: str) -> Optional[ServerConfig]:
    return _parse_userinfo_link(link, "trojan")


def parse_ss(link: str) -> Optional[ServerConfig]:
    """Parse ss:// links in SIP002 and legacy forms.

    SIP002:  ss://<base64(method:password)>@host:port#name
             ss://method:password@host:port#name
    Legacy:  ss://<base64(method:password@host:port)>#name
    """
    rest = link[len("ss://"):]
    name_part = ""
    if "#" in rest:
        rest, _, name_part = rest.partition("#")
    # Drop any plugin query (e.g. ?plugin=...); it does not affect host/port.
    rest = rest.partition("?")[0]

    if "@" in rest:
        userinfo, _, host_port = rest.rpartition("@")
        decoded_userinfo = b64_decode_loose(urllib.parse.unquote(userinfo))
        if decoded_userinfo is None or ":" not in decoded_userinfo:
            # Plain (non-base64) method:password userinfo.
            if ":" not in urllib.parse.unquote(userinfo):
                return None
        split = _split_host_port(host_port)
        if split is None:
            return None
        host, port = split
    else:
        # Legacy form: the whole authority is base64(method:password@host:port).
        decoded = b64_decode_loose(rest)
        if decoded is None or "@" not in decoded:
            return None
        _, _, host_port = decoded.rpartition("@")
        split = _split_host_port(host_port)
        if split is None:
            return None
        host, port = split

    name = _clean_name(name_part, f"{host}:{port}")
    return ServerConfig(protocol="ss", name=name, host=host, port=port, raw=link)


_PARSERS = {
    "vmess": parse_vmess,
    "vless": parse_vless,
    "trojan": parse_trojan,
    "ss": parse_ss,
}


def parse_link(line: str) -> Optional[ServerConfig]:
    """Parse a single subscription link; return None if malformed/unsupported."""
    line = line.strip()
    if not line or "://" not in line:
        return None
    scheme = line.split("://", 1)[0].strip().lower()
    parser = _PARSERS.get(scheme)
    if parser is None:
        return None
    try:
        return parser(line)
    except Exception:
        # Bad input must never crash the tool.
        return None


def parse_subscription(text: str) -> tuple[list[ServerConfig], int]:
    """Parse a subscription body into (servers, skipped_line_count)."""
    link_text = extract_link_text(text)
    servers: list[ServerConfig] = []
    skipped = 0
    for raw_line in link_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        server = parse_link(line)
        if server is None:
            skipped += 1
        else:
            servers.append(server)
    return servers, skipped


# ---------------------------------------------------------------------------
# Latency testing
# ---------------------------------------------------------------------------

def measure_latency(host: str, port: int, timeout: float = 3.0) -> Optional[float]:
    """Measure TCP connect latency in milliseconds, or None if unreachable."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except (OSError, OverflowError, ValueError, UnicodeError):
        return None
    return (time.perf_counter() - start) * 1000.0


def sort_results(results: list[TestResult]) -> list[TestResult]:
    """Sort fastest first; unreachable servers go last."""
    return sorted(
        results,
        key=lambda r: (r.latency_ms is None, r.latency_ms if r.latency_ms is not None else 0.0),
    )


def test_servers(
    servers: list[ServerConfig], timeout: float = 3.0, workers: int = 20
) -> list[TestResult]:
    """Latency-test all servers concurrently; return sorted results."""
    if not servers:
        return []

    def _test(server: ServerConfig) -> TestResult:
        return TestResult(server=server, latency_ms=measure_latency(server.host, server.port, timeout))

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = list(pool.map(_test, servers))
    return sort_results(results)


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def format_table(results: list[TestResult]) -> str:
    """Render results as an aligned text table."""
    headers = ("#", "Name", "Protocol", "Host:Port", "Latency ms")
    rows: list[tuple[str, str, str, str, str]] = []
    for index, result in enumerate(results, start=1):
        server = result.server
        name = server.name if len(server.name) <= 40 else server.name[:37] + "..."
        latency = f"{result.latency_ms:.1f}" if result.latency_ms is not None else "timeout"
        rows.append((str(index), name, server.protocol, f"{server.host}:{server.port}", latency))

    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def _line(cells: tuple[str, ...]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    lines = [_line(headers), _line(tuple("-" * w for w in widths))]
    lines.extend(_line(row) for row in rows)
    return "\n".join(lines)


def format_json(results: list[TestResult], skipped: int) -> str:
    """Render results as JSON with summary metadata."""
    payload = {
        "total": len(results),
        "reachable": sum(1 for r in results if r.reachable),
        "skipped": skipped,
        "results": [
            {
                "rank": index,
                "name": r.server.name,
                "protocol": r.server.protocol,
                "host": r.server.host,
                "port": r.server.port,
                "latency_ms": round(r.latency_ms, 2) if r.latency_ms is not None else None,
                "reachable": r.reachable,
            }
            for index, r in enumerate(results, start=1)
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_csv(results: list[TestResult]) -> str:
    """Render results as CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["rank", "name", "protocol", "host", "port", "latency_ms", "reachable"])
    for index, r in enumerate(results, start=1):
        writer.writerow(
            [
                index,
                r.server.name,
                r.server.protocol,
                r.server.host,
                r.server.port,
                f"{r.latency_ms:.2f}" if r.latency_ms is not None else "",
                str(r.reachable).lower(),
            ]
        )
    return buffer.getvalue().rstrip("\n")


# ---------------------------------------------------------------------------
# Input handling
# ---------------------------------------------------------------------------

def fetch_url(url: str, timeout: float = 15.0) -> str:
    """Fetch subscription text from a URL."""
    request = urllib.request.Request(url, headers={"User-Agent": f"v2ray-sub-tester/{__version__}"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def read_input(args: argparse.Namespace, parser: argparse.ArgumentParser) -> str:
    """Resolve the subscription text from --file / --url / argument / stdin."""
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError as exc:
            parser.error(f"cannot read file '{args.file}': {exc}")
    if args.url:
        try:
            return fetch_url(args.url)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            parser.error(f"cannot fetch URL '{args.url}': {exc}")
    if args.subscription:
        return args.subscription
    if args.stdin or not sys.stdin.isatty():
        return sys.stdin.read()
    parser.error("no input: pass a subscription string, --file, --url, or pipe data via stdin")
    raise AssertionError("unreachable")  # parser.error exits


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="v2ray-sub-tester",
        description=(
            "Parse a V2Ray/Xray subscription (vmess, vless, trojan, ss) and "
            "latency-test its servers with concurrent TCP connect timing."
        ),
        epilog=(
            "Examples:\n"
            "  v2ray-sub-tester --file subscription.txt\n"
            "  v2ray-sub-tester --url https://example.com/sub --top 5\n"
            "  v2ray-sub-tester --file subscription.txt --json\n"
            "  v2ray-sub-tester --file subscription.txt --csv -o results.csv\n"
            "  cat subscription.txt | v2ray-sub-tester\n"
            "\n"
            "Exit codes: 0 = at least one server reachable, 1 = none reachable."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "subscription",
        nargs="?",
        help="raw subscription text (base64 body or newline-separated links)",
    )
    parser.add_argument("-f", "--file", metavar="PATH", help="read the subscription from a local file")
    parser.add_argument("-u", "--url", metavar="URL", help="fetch the subscription from a URL")
    parser.add_argument("--stdin", action="store_true", help="read the subscription from stdin")
    parser.add_argument(
        "-t", "--timeout", type=float, default=3.0, metavar="SECONDS",
        help="per-server TCP connect timeout (default: 3.0)",
    )
    parser.add_argument(
        "-w", "--workers", type=int, default=20, metavar="N",
        help="number of concurrent test workers (default: 20)",
    )
    parser.add_argument(
        "--top", type=int, default=None, metavar="N",
        help="only show the N fastest servers",
    )
    parser.add_argument("--json", action="store_true", help="output JSON instead of a table")
    parser.add_argument("--csv", action="store_true", help="output CSV instead of a table")
    parser.add_argument(
        "-o", "--output", metavar="PATH",
        help="write the output (table, JSON or CSV) to a file instead of stdout",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    if args.top is not None and args.top < 1:
        parser.error("--top must be at least 1")
    if args.json and args.csv:
        parser.error("--json and --csv cannot be used together")

    text = read_input(args, parser)
    servers, skipped = parse_subscription(text)
    if skipped:
        print(f"warning: skipped {skipped} malformed or unsupported line(s)", file=sys.stderr)
    if not servers:
        print("error: no valid servers found in the subscription", file=sys.stderr)
        return 1

    results = test_servers(servers, timeout=args.timeout, workers=args.workers)
    any_reachable = any(r.reachable for r in results)

    shown = results[: args.top] if args.top is not None else results

    if args.json:
        output = format_json(shown, skipped)
    elif args.csv:
        output = format_csv(shown)
    else:
        output = format_table(shown)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(output + "\n")
        except OSError as exc:
            print(f"error: cannot write output file '{args.output}': {exc}", file=sys.stderr)
            return 1
    else:
        print(output)

    return 0 if any_reachable else 1


if __name__ == "__main__":
    sys.exit(main())
