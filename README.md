# Domain Exposure

**One URL in, your whole external footprint attributed.** Enter a URL. Domain
Exposure discovers every related domain and apex, resolves them to public IPs,
then cross-checks each one against what your tenant actually owns and watches —
Azure public IPs, Defender for Endpoint internet-facing devices, and Entra
trusted named locations — and tells you, per asset, whether it is **internal and
monitored**, **internal and blind**, **trusted perimeter**, or **someone else's
box**.

> ⚠️ Passive discovery only. No packets are sent to the target; all reads are
> against official sources (certificate transparency, passive DNS) and your own
> Microsoft tenant. Only run it for domains you own or are authorised to assess.

## What it does

| Stage | What it does |
|---|---|
| Expand | Derive the registrable domain from the URL; enumerate subdomains (subfinder, passive) and related apex domains (certificate-transparency + registrant pivot, best-effort) |
| Resolve | Resolve every hostname to its public IPv4/IPv6 addresses |
| Attribute | Match each IP against three authoritative tenant sources (see below) |
| Classify | Place every asset in one exposure bucket; look up ASN/hoster for anything unowned |
| Dashboard | Live table + summary: all URLs and IPs, their owner, and whether Defender watches them |

### The three internal sources

| Source | API | What it tells us |
|---|---|---|
| **Azure public IPs** | Azure Resource Graph (`microsoft.network/publicipaddresses`, Front Door / App Gateway frontends) | IPs your Azure subscriptions own |
| **MDE internet-facing** | Microsoft Graph advanced hunting (`POST /security/runHuntingQuery`, `DeviceInfo` where `IsInternetFacing`) | Public IPs that are a real device Defender monitors |
| **Entra trusted named locations** | Microsoft Graph (`/identity/conditionalAccess/namedLocations`, `isTrusted == true`) | IP ranges you've declared as your trusted perimeter |

### Exposure buckets

Every discovered asset lands in exactly one bucket:

| Bucket | Meaning | Signal |
|---|---|---|
| **Owned + Monitored** | IP is an Azure public IP **and** an MDE internet-facing device sits on it | Good |
| **Owned, unmonitored** | Azure public IP with no Defender agent behind it | Watch — Azure asset, no EDR |
| **Trusted perimeter** | IP falls inside an Entra trusted named-location range | Info — declared on-prem egress |
| **External hoster** | Resolves to a third-party ASN (CDN, SaaS, hosting), not in any owned set | Expected for CDN; note the origin is hidden behind it |
| **Unattributed** | Resolves, matches nothing, ASN unclassified | Investigate — possible shadow IT |
| **Unresolved** | No A/AAAA record | — |

Honest by default: a source the signed-in user can't read is shown as
**not authorised** with the reason, never silently dropped. An IP behind a CDN
or WAF is labelled as such — its true origin is not asserted.

## Authentication

Single-tenant Microsoft Entra app registration, **delegated** flow (the app acts
as the signed-in user, who holds **Global Reader**). The one app registration
spans two token audiences:

- **Microsoft Graph** (delegated): `Policy.Read.All` (named locations),
  `ThreatHunting.Read.All` (MDE advanced hunting), plus `User.Read`, `openid`,
  `profile`, `offline_access`
- **Azure Service Management** (delegated): `user_impersonation` (Azure Resource
  Graph)

**Prerequisite for the signed-in user** — because the data lives in three
different control planes:

| Source | Role the user needs |
|---|---|
| Entra named locations | Global Reader (Entra) ✅ |
| MDE advanced hunting | Global Reader usually covers it; some tenants gate hunting behind Defender Unified RBAC — verify in-tenant |
| Azure public IPs | **Azure RBAC Reader** on the subscriptions — Entra Global Reader grants *nothing* in Azure RBAC |

If the user lacks Azure RBAC Reader, Domain Exposure still runs and reports the
Azure source as **not authorised**.

Configure with environment variables (see `.env.example`, to be added with the
code):

```
DOMAINEXP_TENANT_ID=<tenant guid>
DOMAINEXP_CLIENT_ID=<app registration client id>
DOMAINEXP_REDIRECT_URI=http://127.0.0.1:5057/auth/callback
```

## Layout

- `app.py` — Flask server, API and delegated sign-in (MSAL)
- `static/` — single-page dashboard
- `domainexp/` — the package
  - `discovery/` — subfinder wrapper, apex pivot, DNS resolution
  - `sources/` — `azure_ips.py`, `mde.py`, `named_locations.py`
  - `classify.py` — IP matching and bucket assignment
  - `asn.py` — ASN / hoster classification
  - `auth.py` — MSAL delegated auth, per-audience tokens
  - `pipeline.py` — stage order
  - `model.py` — asset records and bucket enums
- `tests/` — pytest suite

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

## Run and test

```
pip install -r requirements-dev.txt
python app.py                # http://127.0.0.1:5057 (DOMAINEXP_PORT to change)
python -m pytest -q
```

This app is **standalone**: it never imports from, links to or names other
tools in code, UI or docs.
