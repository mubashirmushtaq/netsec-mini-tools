"""Core logic for netsec-mini-tools. Stdlib only, defensive/authorized use."""
import hashlib
import ipaddress
import math
import re
from urllib.parse import quote


def subnet_info(cidr: str) -> dict:
    net = ipaddress.ip_network(cidr, strict=False)
    # Match ipaddress.hosts() without enumerating the address space.
    # Point-to-point networks and single-address networks include all addresses.
    if net.num_addresses == 1:
        # Preserve the scope identifier on a single IPv6 address, if present.
        first_host = last_host = net.network_address
        usable_hosts = 1
    else:
        first_offset = 0 if net.num_addresses == 2 else 1
        last_offset = -2 if net.version == 4 and net.num_addresses > 2 else -1
        first_host = net[first_offset]
        last_host = net[last_offset]
        usable_hosts = net.num_addresses - first_offset + last_offset + 1
    return {
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address) if net.version == 4 else None,
        "netmask": str(net.netmask),
        "prefix": net.prefixlen,
        "total_addresses": net.num_addresses,
        "usable_hosts": usable_hosts,
        "first_host": str(first_host),
        "last_host": str(last_host),
        "is_private": net.is_private,
    }


def rtsp_url(brand: str, host: str, channel: int = 1, stream: str = "main",
             username: str = "admin", password: str = "PASSWORD", port: int = 554) -> str:
    """Build a Hikvision/Dahua RTSP URL. Use a view-only account; never commit real passwords."""
    brand = brand.lower()
    if channel < 1:
        raise ValueError("channel must be >= 1")
    if stream not in ("main", "sub"):
        raise ValueError("stream must be main or sub")
    user = quote(username, safe="")
    pw = quote(password, safe="")
    if brand == "hikvision":
        code = channel * 100 + (1 if stream == "main" else 2)
        path = f"/Streaming/Channels/{code}"
    elif brand == "dahua":
        subtype = 0 if stream == "main" else 1
        path = f"/cam/realmonitor?channel={channel}&subtype={subtype}"
    else:
        raise ValueError("brand must be hikvision or dahua")
    return f"rtsp://{user}:{pw}@{host}:{port}{path}"


_HASH_LENGTHS = {32: "MD5", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256",
                 96: "SHA-384", 128: "SHA-512"}


def identify_hash(value: str) -> dict:
    v = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]+", v) and len(v) in _HASH_LENGTHS:
        return {"likely": _HASH_LENGTHS[len(v)], "length": len(v), "encoding": "hex"}
    if v.startswith(("$2a$", "$2b$", "$2y$")):
        return {"likely": "bcrypt", "length": len(v), "encoding": "modular crypt"}
    if v.startswith("$argon2"):
        return {"likely": "Argon2", "length": len(v), "encoding": "modular crypt"}
    return {"likely": "unknown", "length": len(v), "encoding": "unknown"}


def password_strength(password: str) -> dict:
    """Local-only estimate. The password is never stored or sent anywhere."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 32
    bits = round(len(password) * math.log2(pool), 1) if pool else 0.0
    label = ("very weak" if bits < 40 else "weak" if bits < 60 else
             "fair" if bits < 80 else "strong" if bits < 100 else "very strong")
    return {"length": len(password), "entropy_bits_estimate": bits, "label": label}


SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "nosniff",
    "x-frame-options": "clickjacking protection",
    "referrer-policy": "referrer policy",
    "permissions-policy": "permissions policy",
}


def score_security_headers(headers: dict) -> dict:
    present = {k.lower() for k in headers}
    found = [name for key, name in SECURITY_HEADERS.items() if key in present]
    missing = [name for key, name in SECURITY_HEADERS.items() if key not in present]
    return {"score": f"{len(found)}/{len(SECURITY_HEADERS)}", "present": found, "missing": missing}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
