# netsec-mini-tools

Small, dependency-free networking & security utilities in Python (stdlib only),
built from real CCTV/site and lab work. For **authorized, defensive use only** —
run network checks only against systems you own or are permitted to test.

## Tools

| Command | What it does |
|---|---|
| `subnet 192.168.1.0/24` | CIDR calculator: network, broadcast, usable hosts |
| `rtsp-url hikvision 192.0.2.10 --channel 3 --stream sub` | Hikvision/Dahua RTSP URL builder |
| `dns example.com` | Resolve A/AAAA records |
| `tls example.com` | TLS certificate expiry + issuer |
| `headers https://example.com` | HTTP security-headers score |
| `port-check 192.0.2.10 22,80,443` | TCP connect check (your systems only) |
| `hash-id <hash>` | Identify hash format (MD5/SHA/bcrypt/Argon2) |
| `password-check '<password>'` | Local-only strength estimate |
| `sha256 'text'` | SHA-256 of text |

## Run

```bash
git clone https://github.com/mubashirmushtaq/netsec-mini-tools
cd netsec-mini-tools
python3 -m netsec_tools subnet 10.0.0.0/24
python3 -m unittest discover -s tests -v
```

No installation or dependencies needed (Python 3.10+).

## Safety notes
- Never commit real passwords, recorder IPs, or customer data.
- For cameras, use a view-only recorder account and keep RTSP on LAN/VPN.
- `password-check` runs locally; nothing is stored or sent anywhere.

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues are labelled
`good first issue` — docs, tests, and new small defensive tools welcome.

## License
MIT — see [LICENSE](LICENSE).
