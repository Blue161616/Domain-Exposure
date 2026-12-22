"""DNS resolution of hostnames to public IPs."""
from __future__ import annotations

try:
    import dns.resolver  # type: ignore
    _HAVE_DNS = True
except Exception:  # pragma: no cover - import guard
    _HAVE_DNS = False


def resolve_host(host: str, timeout: float = 5.0) -> list[str]:
    """Resolve A and AAAA records for a hostname. Returns a sorted list of IP
    strings, empty on NXDOMAIN / no records / timeout."""
    if not _HAVE_DNS or not host:
        return []
    ips: set[str] = set()
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    for rdtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, rdtype)
            for rdata in answer:
                ips.add(rdata.to_text().strip())
        except Exception:
            continue
    return sorted(ips)
