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


def cname_target(host: str, timeout: float = 5.0) -> str:
    """Return the host's CNAME target, or '' if it is not an alias / lookup
    failed. Used only for names with no A/AAAA answer, to spot dangling aliases
    (a CNAME to a target that no longer resolves — a takeover risk)."""
    if not _HAVE_DNS or not host:
        return ""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answer = resolver.resolve(host, "CNAME")
        for rdata in answer:
            return rdata.to_text().strip().rstrip(".")
    except Exception:
        return ""
    return ""


# Authoritative-nameserver substring → DNS operator. Tells the operator who runs
# the zone (who to ask for a DNS change), separate from who hosts the server.
_NS_MARKERS: list[tuple[str, str]] = [
    ("transip", "TransIP"),
    ("cloudflare", "Cloudflare"),
    ("azure-dns", "Azure DNS"),
    ("awsdns", "AWS Route 53"),
    ("googledomains", "Google Domains"),
    ("google", "Google Cloud DNS"),
    ("domaincontrol", "GoDaddy"),
    ("registrar-servers", "Namecheap"),
    ("dnsmadeeasy", "DNS Made Easy"),
    ("nsone", "NS1"),
    ("ultradns", "UltraDNS"),
    ("akam", "Akamai"),
    ("he.net", "Hurricane Electric"),
    ("digitalocean", "DigitalOcean"),
    ("one.com", "One.com"),
    ("hostnet", "Hostnet"),
    ("yourhosting", "YourHosting"),
    ("versio", "Versio"),
    ("mijndomein", "Mijndomein"),
    ("antagonist", "Antagonist"),
    ("openprovider", "Openprovider"),
    ("worldstream", "Worldstream"),
]


def classify_ns(names) -> str:
    """Map a list of nameserver hostnames to a DNS operator, or '' if unknown.
    Falls back to the nameserver's own registrable domain so something useful
    shows even for an operator we don't recognise."""
    low = [str(n).rstrip(".").lower() for n in names if n]
    for ns in low:
        for marker, provider in _NS_MARKERS:
            if marker in ns:
                return provider
    if low:
        parts = low[0].split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else low[0]
    return ""


def dns_provider(domain: str, timeout: float = 5.0) -> str:
    """Resolve the authoritative nameservers for a domain and name the operator.
    Returns '' on failure (honest unknown, never a wrong name)."""
    if not _HAVE_DNS or not domain:
        return ""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answer = resolver.resolve(domain, "NS")
        return classify_ns([r.to_text() for r in answer])
    except Exception:
        return ""
