"""Keep only internet-facing service software for the exposure view.

A device's full installed inventory (browsers, runtimes, office apps, SDKs, npm
and pip packages) is noise when the question is "what is listening on this
public IP". We match the friendly software label, case-insensitively, against a
small allow-list of web/app servers, databases, mail/FTP daemons and the
remote-access services that matter. The underlying parsers stay complete — this
is a display policy, applied once in the pipeline, so the raw inventory is still
there if we ever want a "show all installed" toggle.
"""

WEB_KEYWORDS = (
    # web / application servers
    "internet information services", "iis",
    "apache", "tomcat", "httpd",
    "nginx", "openresty", "lighttpd", "caddy", "haproxy", "traefik",
    "jboss", "wildfly", "websphere", "weblogic", "glassfish", "jetty",
    "kestrel", "node.js", "nodejs",
    # databases
    "mysql", "mariadb", "postgresql", "postgres", "sql server", "mssql",
    "redis", "mongodb", "memcached", "elasticsearch",
    # mail / ftp / remote access
    "openssh", "exchange server", "postfix", "exim", "dovecot",
    "vsftpd", "proftpd", "pure-ftpd", "openvpn", "wireguard",
)


def is_web_software(label: str) -> bool:
    """True when the label names an internet-facing service (web/db/mail/ssh…)."""
    low = (label or "").lower()
    return any(k in low for k in WEB_KEYWORDS)


def web_software_only(labels) -> list[str]:
    """Filter a software label list to the web/server entries, order preserved."""
    out: list[str] = []
    for label in labels or []:
        if is_web_software(label) and label not in out:
            out.append(label)
    return out
