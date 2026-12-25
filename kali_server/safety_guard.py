import ipaddress
import re
import socket
from urllib.parse import urlparse

# Define strictly allowed scopes
ALLOWED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("10.0.0.0/8"),       # Private class A
    ipaddress.ip_network("172.16.0.0/12"),    # Private class B
    ipaddress.ip_network("192.168.0.0/16"),   # Private class C
    ipaddress.ip_network("fc00::/7"),         # IPv6 ULA
    ipaddress.ip_network("92.205.12.199/32"), # Specific Public IP
]

ALLOWED_DOMAINS = [
    "localhost",
    "testbed",
    "skyonline-plus.com",
    "civo.com",
    # Genetec VDP Official In-Scope Domains
    "clearance.network",
    "clearid.io",
    "genetec.cloud",
    "genetec.com",
    "genetec.one",
    "geneteccloud.com",
    "autovu.com",
    "autovu.cloud",
    "ops.center",
    # Stadler Rail VDP Official In-Scope Domain
    "stadlerrail.com",
]


def _extract_host(target: str) -> str:
    cleaned = (target or "").strip()
    if not cleaned:
        raise PermissionError("Blocked: Empty target.")

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or ""
        if not host:
            raise PermissionError(f"Blocked: Could not parse hostname from '{cleaned}'.")
        return host.strip("[]")

    if "/" in cleaned:
        cleaned = cleaned.split("/", 1)[0]

    # Preserve bare IPv6 literals; handle [ipv6]:port and host:port cleanly
    if cleaned.startswith("[") and "]" in cleaned:
        return cleaned[1:cleaned.index("]")]
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    if ":" in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    return cleaned


def is_target_allowed(target: str) -> bool:
    """
    Checks if a target (IP, hostname, or URL) falls strictly within authorized scope.
    Raises PermissionError if the target is out-of-scope or resolves to an external IP.
    """
    cleaned_target = _extract_host(target)
    if not cleaned_target or cleaned_target.startswith(("-", ".")):
        raise PermissionError(f"Blocked: Invalid target '{cleaned_target}'.")

    # Check allowed local hostnames
    cleaned_lower = cleaned_target.lower().rstrip(".")
    is_valid_local = len(cleaned_lower) > len(".local") and cleaned_lower.endswith(".local")
    if is_valid_local or any(
        cleaned_lower == d or cleaned_lower.endswith("." + d) for d in ALLOWED_DOMAINS
    ):
        return True

    # Try validating directly as IPv4/IPv6 address
    try:
        ip_obj = ipaddress.ip_address(cleaned_target)
        for net in ALLOWED_NETWORKS:
            if ip_obj in net:
                return True
        raise PermissionError(f"Target IP {cleaned_target} is out of authorized scope.")
    except ValueError:
        pass

    # Resolve domain to ALL IPv4/IPv6 addresses and validate every answer
    try:
        infos = socket.getaddrinfo(cleaned_target, None, type=socket.SOCK_STREAM)
        resolved_ips = sorted({info[4][0] for info in infos if info and info[4]})
        if not resolved_ips:
            raise PermissionError(f"Target '{cleaned_target}' returned no DNS records.")
        for ip_str in resolved_ips:
            ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
            if not any(ip_obj in net for net in ALLOWED_NETWORKS):
                raise PermissionError(
                    f"Target '{cleaned_target}' resolves to {ip_str}, which is out of scope."
                )
        return True
    except (socket.gaierror, UnicodeError, ValueError):
        raise PermissionError(f"Target '{cleaned_target}' could not be resolved or is not allowed.")


def is_passive_target_allowed(target: str) -> bool:
    """
    Passive enum (Subfinder) does not probe targets directly,
    so public domains are allowed. Reject empty, flag-like, or malformed input.
    """
    cleaned = (target or "").strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise PermissionError("Invalid passive target.")
    if cleaned.startswith("-"):
        raise PermissionError("Invalid passive target (looks like a CLI flag).")
    host = _extract_host(cleaned)
    if not host or host.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._\-]+", host):
        raise PermissionError(f"Invalid passive target domain: '{cleaned}'.")
    return True


def filter_allowed_targets(targets: list, raise_if_all_blocked: bool = True) -> tuple:
    """
    يفحص قائمة أهداف عبر is_target_allowed ويرجع (المسموح, المحظور).
    يرفض الكل بـ PermissionError لو مفيش ولا هدف مسموح وكان raise_if_all_blocked=True.
    """
    allowed, blocked = [], []
    for t in targets or []:
        item = str(t).strip()
        if not item:
            continue
        try:
            is_target_allowed(item)
            allowed.append(item)
        except PermissionError as exc:
            blocked.append({"target": item, "reason": str(exc)})
    if raise_if_all_blocked and not allowed and blocked:
        raise PermissionError(
            f"All {len(blocked)} targets are outside authorized scope (e.g., {blocked[0]['reason']})."
        )
    return allowed, blocked
