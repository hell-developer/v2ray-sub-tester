"""Tests for v2ray_sub_tester parsing, sorting and latency measurement.

Written as pytest tests with plain asserts; they require no network access
(the only sockets used are localhost listeners opened by the tests).
"""

import base64
import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from v2ray_sub_tester import (  # noqa: E402
    ServerConfig,
    TestResult,
    format_csv,
    format_json,
    format_table,
    main,
    measure_latency,
    parse_link,
    parse_subscription,
    sort_results,
)

FAKE_UUID = "11111111-2222-4333-8444-555555555555"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _b64_urlsafe_unpadded(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def _vmess_link(name: str = "Example VMess", host: str = "vmess.example.com", port: int = 443) -> str:
    payload = {
        "v": "2",
        "ps": name,
        "add": host,
        "port": str(port),
        "id": FAKE_UUID,
        "aid": "0",
        "net": "tcp",
        "type": "none",
        "tls": "tls",
    }
    return "vmess://" + _b64(json.dumps(payload))


def _vless_link() -> str:
    return (
        f"vless://{FAKE_UUID}@vless.example.com:8443"
        "?encryption=none&security=tls&type=tcp#Example%20VLESS"
    )


def _trojan_link() -> str:
    return "trojan://example-password@trojan.example.com:443?security=tls#Example%20Trojan"


def _ss_sip002_link() -> str:
    userinfo = _b64_urlsafe_unpadded("aes-256-gcm:example-password")
    return f"ss://{userinfo}@ss.example.com:8388#Example%20SS"


def _ss_legacy_link() -> str:
    authority = _b64("aes-256-gcm:example-password@legacy.example.com:8389")
    return f"ss://{authority}#Example%20Legacy"


# ---------------------------------------------------------------------------
# Link parsing
# ---------------------------------------------------------------------------

def test_parse_vmess():
    server = parse_link(_vmess_link())
    assert server is not None
    assert server.protocol == "vmess"
    assert server.name == "Example VMess"
    assert server.host == "vmess.example.com"
    assert server.port == 443


def test_parse_vmess_urlsafe_unpadded():
    payload = {"ps": "VMess WS", "add": "ws.example.com", "port": 80, "id": FAKE_UUID}
    link = "vmess://" + _b64_urlsafe_unpadded(json.dumps(payload))
    server = parse_link(link)
    assert server is not None
    assert server.host == "ws.example.com"
    assert server.port == 80
    assert server.name == "VMess WS"


def test_parse_vless():
    server = parse_link(_vless_link())
    assert server is not None
    assert server.protocol == "vless"
    assert server.name == "Example VLESS"
    assert server.host == "vless.example.com"
    assert server.port == 8443


def test_parse_trojan():
    server = parse_link(_trojan_link())
    assert server is not None
    assert server.protocol == "trojan"
    assert server.name == "Example Trojan"
    assert server.host == "trojan.example.com"
    assert server.port == 443


def test_parse_ss_sip002_base64_userinfo():
    server = parse_link(_ss_sip002_link())
    assert server is not None
    assert server.protocol == "ss"
    assert server.name == "Example SS"
    assert server.host == "ss.example.com"
    assert server.port == 8388


def test_parse_ss_sip002_plain_userinfo():
    server = parse_link("ss://aes-256-gcm:example-password@plain.example.com:8388#Plain%20SS")
    assert server is not None
    assert server.host == "plain.example.com"
    assert server.port == 8388
    assert server.name == "Plain SS"


def test_parse_ss_legacy():
    server = parse_link(_ss_legacy_link())
    assert server is not None
    assert server.protocol == "ss"
    assert server.name == "Example Legacy"
    assert server.host == "legacy.example.com"
    assert server.port == 8389


def test_parse_ipv6_host():
    server = parse_link(f"vless://{FAKE_UUID}@[2001:db8::1]:443#IPv6")
    assert server is not None
    assert server.host == "2001:db8::1"
    assert server.port == 443


# ---------------------------------------------------------------------------
# Subscription decoding
# ---------------------------------------------------------------------------

def test_base64_subscription_padded():
    body = "\n".join([_vmess_link(), _vless_link(), _trojan_link()])
    servers, skipped = parse_subscription(_b64(body))
    assert skipped == 0
    assert [s.protocol for s in servers] == ["vmess", "vless", "trojan"]


def test_base64_subscription_unpadded_urlsafe():
    body = "\n".join([_vless_link(), _ss_sip002_link()])
    servers, skipped = parse_subscription(_b64_urlsafe_unpadded(body))
    assert skipped == 0
    assert len(servers) == 2


def test_plain_subscription():
    body = "\n".join([_trojan_link(), _ss_legacy_link()])
    servers, skipped = parse_subscription(body)
    assert skipped == 0
    assert [s.protocol for s in servers] == ["trojan", "ss"]


def test_malformed_lines_skipped():
    body = "\n".join(
        [
            _vless_link(),
            "this is not a link",
            "vmess://!!!not-base64-json!!!",
            "unknown://example.com:1234",
            "vless://missing-host",
            "",
            _trojan_link(),
        ]
    )
    servers, skipped = parse_subscription(body)
    assert len(servers) == 2
    assert skipped == 4


def test_parse_link_never_crashes_on_garbage():
    for junk in ["", "://", "vmess://", "ss://", "vless://@", "trojan://:99999", "\x00\x01"]:
        assert parse_link(junk) is None


# ---------------------------------------------------------------------------
# Sorting and output
# ---------------------------------------------------------------------------

def _result(name: str, latency):
    return TestResult(
        server=ServerConfig(protocol="vless", name=name, host="example.com", port=443),
        latency_ms=latency,
    )


def test_sort_results_fastest_first_unreachable_last():
    results = [_result("slow", 300.0), _result("dead", None), _result("fast", 10.0), _result("mid", 50.0)]
    ordered = sort_results(results)
    assert [r.server.name for r in ordered] == ["fast", "mid", "slow", "dead"]


def test_format_outputs():
    results = sort_results([_result("b", None), _result("a", 12.34)])
    table = format_table(results)
    assert "Name" in table and "Latency ms" in table and "timeout" in table

    payload = json.loads(format_json(results, skipped=1))
    assert payload["total"] == 2
    assert payload["reachable"] == 1
    assert payload["skipped"] == 1
    assert payload["results"][0]["name"] == "a"
    assert payload["results"][1]["latency_ms"] is None

    csv_text = format_csv(results)
    assert csv_text.splitlines()[0] == "rank,name,protocol,host,port,latency_ms,reachable"
    assert ",a,vless,example.com,443,12.34,true" in csv_text


# ---------------------------------------------------------------------------
# Latency measurement (localhost only)
# ---------------------------------------------------------------------------

def test_measure_latency_localhost_returns_float():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        latency = measure_latency("127.0.0.1", port, timeout=2.0)
    assert isinstance(latency, float)
    assert latency >= 0.0


def test_measure_latency_closed_port_returns_none():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
    # Socket is closed now, so nothing listens on closed_port.
    assert measure_latency("127.0.0.1", closed_port, timeout=1.0) is None


# ---------------------------------------------------------------------------
# CLI end-to-end (localhost only)
# ---------------------------------------------------------------------------

def test_main_exit_code_zero_when_reachable(capsys=None):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        port = listener.getsockname()[1]
        link = f"vless://{FAKE_UUID}@127.0.0.1:{port}#Local"
        exit_code = main([link, "--timeout", "2"])
    assert exit_code == 0


def test_main_exit_code_one_when_unreachable(capsys=None):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
    link = f"vless://{FAKE_UUID}@127.0.0.1:{closed_port}#Local"
    exit_code = main([link, "--timeout", "1"])
    assert exit_code == 1
