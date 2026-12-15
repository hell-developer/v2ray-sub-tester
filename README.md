# v2ray-sub-tester

A small, dependency-free Python CLI that parses V2Ray/Xray subscriptions and latency-tests every server in them — so you can quickly see which servers are alive and which are fastest.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

## Features

- **Subscription input from anywhere** — local file, URL, raw string argument, or stdin
- **Base64 or plain** — accepts base64-encoded subscription bodies (standard and urlsafe, padded or not) and plain newline-separated links
- **Four protocols** — `vmess://`, `vless://`, `trojan://`, and `ss://` (both SIP002 and legacy Shadowsocks forms)
- **Concurrent TCP latency tests** — all servers are tested in parallel with a configurable worker pool
- **Sorted results** — fastest first, unreachable servers last
- **Multiple output formats** — aligned table, JSON, or CSV, optionally written to a file
- **Robust parsing** — malformed lines are skipped with a warning count; bad input never crashes the tool
- **Zero dependencies** — Python standard library only

## Requirements

- Python **3.10 or newer**
- Nothing to install — no `pip install` needed

## Usage

```bash
# From a local subscription file
python3 v2ray_sub_tester.py --file subscription.txt

# From a subscription URL, show only the 5 fastest
python3 v2ray_sub_tester.py --url https://example.com/subscription --top 5

# Pipe via stdin
cat subscription.txt | python3 v2ray_sub_tester.py

# JSON output
python3 v2ray_sub_tester.py --file subscription.txt --json

# CSV output written to a file
python3 v2ray_sub_tester.py --file subscription.txt --csv -o results.csv

# Slower networks: longer timeout, more workers
python3 v2ray_sub_tester.py --file subscription.txt --timeout 5 --workers 50
```

Example output:

```text
#  Name            Protocol  Host:Port              Latency ms
-  --------------  --------  ---------------------  ----------
1  Fast Server     vless     vless.example.com:443  42.7
2  Backup Server   vmess     vmess.example.com:443  118.3
3  Dead Server     trojan    trojan.example.com:443 timeout
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `subscription` | Raw subscription text as a positional argument | — |
| `-f, --file PATH` | Read the subscription from a local file | — |
| `-u, --url URL` | Fetch the subscription from a URL | — |
| `--stdin` | Read the subscription from stdin | auto-detected |
| `-t, --timeout SECONDS` | Per-server TCP connect timeout | `3.0` |
| `-w, --workers N` | Number of concurrent test workers | `20` |
| `--top N` | Only show the N fastest servers | all |
| `--json` | Output JSON instead of a table | off |
| `--csv` | Output CSV instead of a table | off |
| `-o, --output PATH` | Write output to a file instead of stdout | stdout |

## Supported protocols

| Protocol | Link format | Parsed fields |
| --- | --- | --- |
| VMess | `vmess://<base64 JSON>` | `ps` (name), `add` (host), `port`, `id` |
| VLESS | `vless://<uuid>@host:port?params#name` | name, host, port |
| Trojan | `trojan://<password>@host:port#name` | name, host, port |
| Shadowsocks | `ss://<base64(method:password)>@host:port#name` (SIP002) and `ss://<base64(method:password@host:port)>#name` (legacy) | name, host, port |

IPv6 hosts in brackets (e.g. `[2001:db8::1]:443`) are supported.

## How latency is measured

For each server the tool opens a plain **TCP connection** to `host:port` and measures how long the connect handshake takes, in milliseconds. Tests run concurrently in a thread pool.

> **Note:** a successful TCP connect means the server port is reachable — it is **not** a full proxy test. It does not verify credentials, TLS, or that traffic actually flows through the proxy. Use it to filter dead servers and rank the rest by responsiveness, then confirm with your real client.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | At least one server was reachable |
| `1` | No server was reachable, or no valid servers were found |
| `2` | Usage or input error (invalid arguments, unreadable file, failed URL fetch) |

This makes the tool easy to use in scripts and health-check cron jobs.

## Examples

The [`examples/`](examples/) folder contains a sample subscription with clearly fake servers (`example.com` hosts and placeholder credentials) so you can try the parser safely:

```bash
python3 v2ray_sub_tester.py --file examples/sample-subscription.txt
```

## Tests

```bash
python3 -m pytest tests/
```

The test suite covers all four protocol parsers, base64 subscription decoding (padded and unpadded), malformed-line handling, result sorting, and latency measurement against localhost sockets. No network access is required.

## فارسی

**v2ray-sub-tester** یک ابزار خط فرمان سبک با پایتون است که اشتراک‌های V2Ray/Xray را می‌خواند و تأخیر (پینگ) همه سرورهای داخل آن را تست می‌کند تا سریع ببینید کدام سرورها زنده‌اند و کدام سریع‌ترند.

- ورودی از فایل، لینک (URL)، متن مستقیم یا stdin گرفته می‌شود و هم اشتراک‌های base64 و هم لینک‌های ساده را می‌خواند.
- پروتکل‌های VMess و VLESS و Trojan و Shadowsocks پشتیبانی می‌شوند.
- تست تأخیر با اتصال TCP و به‌صورت هم‌زمان انجام می‌شود؛ خروجی جدول مرتب‌شده، JSON یا CSV است.
- هیچ وابستگی خارجی ندارد؛ فقط پایتون ۳٫۱۰ به بالا لازم است.

نمونه استفاده:

```bash
python3 v2ray_sub_tester.py --file subscription.txt --top 5
```

توجه: این تست فقط اتصال TCP را می‌سنجد و تست کامل پروکسی نیست؛ برای حذف سرورهای مرده و رتبه‌بندی بقیه کاربرد دارد.

## License

MIT — see [LICENSE](LICENSE).

## Author

**Amir Mohammad Fathi** — [GitHub](https://github.com/Amirmohamadfathi) · [Telegram](https://t.me/amiir_fathi)
