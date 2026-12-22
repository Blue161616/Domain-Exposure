"""Passive subdomain enumeration via subfinder.

Mirrors WebProbe's invocation: ``subfinder -silent -duc -d <domain>``. subfinder
is passive (many public sources), so no traffic reaches the target. Returns
None when subfinder is not installed, so the caller can fall back to crt.sh.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess

_DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", re.I)


def find_subfinder(override: str = "") -> str | None:
    if override and os.path.exists(override):
        return override
    return shutil.which("subfinder")


def parse_output(stdout: str, domain: str) -> list[str]:
    """Parse subfinder's -silent output (one host per line)."""
    domain = (domain or "").lower().strip()
    names: set[str] = set()
    for line in stdout.splitlines():
        host = line.strip().lower()
        if host and _DOMAIN_RE.match(host) and (not domain or host.endswith(domain)):
            names.add(host)
    return sorted(names)


def run_subfinder(domain: str, override: str = "", timeout: int = 150) -> list[str] | None:
    """Return discovered subdomains, [] on failure, or None when subfinder is
    not installed (signals the caller to fall back)."""
    exe = find_subfinder(override)
    if not exe:
        return None
    if not _DOMAIN_RE.match(domain or ""):
        return []
    try:
        proc = subprocess.run(
            [exe, "-silent", "-duc", "-d", domain, "-max-time", "2", "-timeout", "20"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return parse_output(proc.stdout, domain)
    except Exception:
        return []
