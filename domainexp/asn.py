"""Offline hoster / CDN classification.

This is a *curated, deliberately small* set of well-known CDN and cloud ranges,
not a full IP-to-ASN dataset. It exists to stop obvious CDN/WAF addresses being
flagged as shadow IT. An address that is not in this set is reported as
unclassified, never guessed. See ARCHITECTURE.md ("open questions") for the plan
to swap this for a full offline IP->ASN dataset.

No network calls: classification is pure CIDR membership.
"""
from __future__ import annotations

import ipaddress

# (cidr, provider, is_cdn). Published, well-known ranges — a subset.
_RANGES: list[tuple[str, str, bool]] = [
    # Cloudflare
    ("104.16.0.0/13", "Cloudflare", True),
    ("172.64.0.0/13", "Cloudflare", True),
    ("173.245.48.0/20", "Cloudflare", True),
    ("103.21.244.0/22", "Cloudflare", True),
    ("131.0.72.0/22", "Cloudflare", True),
    ("2606:4700::/32", "Cloudflare", True),
    # Fastly
    ("151.101.0.0/16", "Fastly", True),
    ("199.232.0.0/16", "Fastly", True),
    # Akamai
    ("23.32.0.0/11", "Akamai", True),
    ("23.192.0.0/11", "Akamai", True),
    ("104.64.0.0/10", "Akamai", True),
    ("184.24.0.0/13", "Akamai", True),
    # Amazon CloudFront (edge)
    ("13.32.0.0/15", "Amazon CloudFront", True),
    ("13.224.0.0/14", "Amazon CloudFront", True),
    ("52.84.0.0/15", "Amazon CloudFront", True),
    ("143.204.0.0/16", "Amazon CloudFront", True),
    # Google
    ("142.250.0.0/15", "Google", True),
    ("172.217.0.0/16", "Google", True),
    ("216.58.192.0/19", "Google", True),
    ("34.96.0.0/20", "Google Cloud", True),
    # Microsoft Azure Front Door / CDN (a small, well-known slice)
    ("13.107.42.0/23", "Azure Front Door", True),
    ("13.107.21.0/24", "Azure Front Door", True),
    ("150.171.0.0/16", "Microsoft", True),
    # GitHub Pages
    ("185.199.108.0/22", "GitHub Pages", True),
    # Common PaaS / hosting
    ("76.76.21.0/24", "Vercel", False),
    ("75.2.60.0/24", "AWS (Netlify/ELB)", False),
    ("99.83.190.0/24", "AWS Global Accelerator", False),
]


def _build() -> list[tuple[object, str, bool]]:
    out: list[tuple[object, str, bool]] = []
    for cidr, provider, is_cdn in _RANGES:
        try:
            out.append((ipaddress.ip_network(cidr), provider, is_cdn))
        except ValueError:
            continue
    return out


_NETWORKS = _build()


def classify_ip(ip: str) -> tuple[str | None, bool]:
    """Return (provider, is_cdn) for a known hoster/CDN range, else (None, False)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None, False
    for network, provider, is_cdn in _NETWORKS:
        if addr.version == network.version and addr in network:
            return provider, is_cdn
    return None, False


# Owner/ASN substring → provider name, used when no curated CIDR matched. The
# owner text comes from the geo lookup (ip-api 'as' + 'org'), so this adds no
# network call. Order matters — more specific markers first.
_OWNER_MARKERS: list[tuple[str, str]] = [
    ("azure", "Microsoft Azure"),
    ("microsoft", "Microsoft"),
    ("msn-as", "Microsoft"),
    ("amazon", "Amazon AWS"),
    ("aws", "Amazon AWS"),
    ("google", "Google Cloud"),
    ("cloudflare", "Cloudflare"),
    ("akamai", "Akamai"),
    ("fastly", "Fastly"),
    ("digitalocean", "DigitalOcean"),
    ("digital ocean", "DigitalOcean"),
    ("oracle", "Oracle Cloud"),
    ("alibaba", "Alibaba Cloud"),
    ("tencent", "Tencent Cloud"),
    ("hetzner", "Hetzner"),
    ("ovh", "OVH"),
    ("linode", "Linode"),
    ("github", "GitHub"),
]


def provider_from_owner(asn: str, org: str) -> str:
    """Best-effort provider name from the network owner/ASN string (no lookup).

    Honest-by-design: this says who hosts the IP (the network owner), not that
    the tenant owns it. Returns '' when nothing well-known matches."""
    hay = f"{asn or ''} {org or ''}".lower()
    for marker, name in _OWNER_MARKERS:
        if marker in hay:
            return name
    return ""
