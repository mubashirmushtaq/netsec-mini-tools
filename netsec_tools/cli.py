"""CLI: python -m netsec_tools <tool> ...  Authorized/defensive use only."""
import argparse
import json
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone

from .core import (identify_hash, password_strength, rtsp_url,
                   score_security_headers, sha256_text, subnet_info)


def _print(obj):
    print(json.dumps(obj, indent=2))


def main(argv=None):
    p = argparse.ArgumentParser(prog="netsec-tools",
                                description="Small networking & security utilities (authorized use only)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("subnet", help="CIDR subnet calculator"); s.add_argument("cidr")
    r = sub.add_parser("rtsp-url", help="Build Hikvision/Dahua RTSP URL")
    r.add_argument("brand", choices=["hikvision", "dahua"]); r.add_argument("host")
    r.add_argument("--channel", type=int, default=1)
    r.add_argument("--stream", choices=["main", "sub"], default="main")
    r.add_argument("--username", default="admin")
    h = sub.add_parser("hash-id", help="Identify a hash format"); h.add_argument("value")
    pw = sub.add_parser("password-check", help="Local password strength estimate")
    pw.add_argument("password")
    d = sub.add_parser("dns", help="Resolve A/AAAA records"); d.add_argument("host")
    t = sub.add_parser("tls", help="TLS certificate expiry check"); t.add_argument("host")
    t.add_argument("--port", type=int, default=443)
    hd = sub.add_parser("headers", help="HTTP security-headers check"); hd.add_argument("url")
    pc = sub.add_parser("port-check", help="TCP connect check (your own systems only)")
    pc.add_argument("host"); pc.add_argument("ports", help="comma list, e.g. 22,80,443")
    sh = sub.add_parser("sha256", help="SHA-256 of text"); sh.add_argument("text")

    a = p.parse_args(argv)
    try:
        if a.cmd == "subnet":
            _print(subnet_info(a.cidr))
        elif a.cmd == "rtsp-url":
            print(rtsp_url(a.brand, a.host, a.channel, a.stream, a.username))
            print("# Replace PASSWORD locally. Use a view-only account; never commit real passwords.",
                  file=sys.stderr)
        elif a.cmd == "hash-id":
            _print(identify_hash(a.value))
        elif a.cmd == "password-check":
            _print(password_strength(a.password))
        elif a.cmd == "dns":
            infos = socket.getaddrinfo(a.host, None)
            _print(sorted({i[4][0] for i in infos}))
        elif a.cmd == "tls":
            ctx = ssl.create_default_context()
            with socket.create_connection((a.host, a.port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=a.host) as ss:
                    cert = ss.getpeercert()
            expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            _print({"host": a.host, "expires": expires.isoformat(),
                    "days_left": (expires - datetime.now(timezone.utc)).days,
                    "issuer": dict(x[0] for x in cert.get("issuer", []))})
        elif a.cmd == "headers":
            req = urllib.request.Request(a.url, method="GET",
                                         headers={"User-Agent": "netsec-mini-tools"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                _print(score_security_headers(dict(resp.headers)))
        elif a.cmd == "port-check":
            results = {}
            for port in [int(x) for x in a.ports.split(",") if x.strip()]:
                try:
                    with socket.create_connection((a.host, port), timeout=3):
                        results[port] = "open"
                except OSError:
                    results[port] = "closed/filtered"
            _print(results)
        elif a.cmd == "sha256":
            print(sha256_text(a.text))
    except Exception as e:  # noqa: BLE001 - CLI boundary
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
