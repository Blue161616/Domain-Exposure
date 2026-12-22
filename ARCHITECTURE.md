# Domain Exposure — architecture plan

Status: **design**. No application code written yet. This document is the plan
the first implementation pass follows.

## Goal

From a single URL, build an attributed map of an organisation's external
footprint: every related domain and IP, and for each IP whether it belongs to
the tenant's Azure estate, is watched by Defender for Endpoint, sits in a
trusted Entra named location, or lives on third-party infrastructure.

The product question it answers: **"Of everything exposed under our name, what
do we actually own and monitor — and what is someone else's box we've forgotten
about?"**

## Pipeline

`domainexp/pipeline.py` runs the stages in order. Each stage appends to a single
run record; nothing blocks the dashboard from rendering partial results.

```
URL
 └─ 1. expand     subdomains (subfinder) + related apexes (CT / registrant)  -> hostnames[]
 └─ 2. resolve    DNS A/AAAA for each hostname                               -> ip[] per host
 └─ 3. attribute  pull the 3 tenant sources once, match every IP            -> matches per ip
 └─ 4. classify   assign one bucket per asset; ASN lookup for unowned IPs    -> buckets
 └─ 5. present     dashboard + JSON
```

The three tenant sources (stage 3) are pulled **once per run**, in parallel,
cached for the run, and matched against the full IP set — not per-IP calls.

## Stage detail

### 1. Expand (`discovery/`)

- **Registrable domain** — derive the apex from the input URL with the public
  suffix list, so `https://app.contoso.co.uk/x` → `contoso.co.uk`.
- **Subdomains** — `discovery/subfinder.py` shells out to the bundled `subfinder`
  binary (passive sources only), parses JSON lines. Mirror WebProbe's invocation
  pattern. Optional provider API keys via config to widen sources.
- **Related apexes** — `discovery/apex.py`, best-effort and clearly labelled as
  such:
  - certificate-transparency search (crt.sh) by organisation / SAN overlap
  - registrant pivot where WHOIS is available
  - an optional operator-supplied seed list of apexes
  No passive method is complete; the UI states this so a missing apex is never
  read as "confirmed none".

### 2. Resolve (`discovery/resolve.py`)

- Resolve A/AAAA for every hostname. No active probing of the target beyond DNS.
- Deduplicate IPs; keep the hostname→IP edges for the dashboard.

### 3. Attribute (`sources/`)

Each source module exposes `fetch() -> Result` returning either data or an
honest `not_authorised` / `error` with the reason. All three run concurrently.

- **`sources/azure_ips.py`** — Azure Resource Graph:
  `POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01`
  Query `microsoft.network/publicipaddresses` for `ipAddress`, plus Front Door
  and Application Gateway frontend IPs. Paginates `$skipToken`. Returns the set
  of owned public IPs with resource id + subscription for context.
- **`sources/mde.py`** — Graph advanced hunting:
  `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery`
  ```
  DeviceInfo
  | where IsInternetFacing == true
  | summarize arg_max(Timestamp, PublicIP, OnboardingStatus) by DeviceId, DeviceName
  ```
  Returns internet-facing devices with their public IP and onboarding status.
- **`sources/named_locations.py`** — Graph:
  `GET https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations`
  Keep `#microsoft.graph.ipNamedLocation` entries where `isTrusted == true`;
  collect `ipRanges[].cidrAddress`.

### 4. Classify (`classify.py` + `asn.py`)

Matching, in priority order, per IP:

1. **Exact** against Azure owned IPs → *Owned*.
2. **Exact** against MDE internet-facing IPs → adds *Monitored*.
   - Azure + MDE → **Owned + Monitored**
   - Azure only → **Owned, unmonitored**
   - MDE only (device not in the Azure IP set, e.g. on-prem/edge) → **Owned + Monitored** (monitored wins; note "not in Azure")
3. **CIDR contains** against trusted named-location ranges → **Trusted perimeter**
   (only if not already owned/monitored).
4. Otherwise **ASN lookup** (`asn.py`):
   - known CDN/SaaS/hosting ASN → **External hoster** (tagged with the provider;
     origin behind it is explicitly not asserted)
   - unknown / unclassified ASN → **Unattributed** (investigate)
5. No resolved IP → **Unresolved**.

`asn.py` uses an offline IP→ASN dataset (no calls to the target). A curated
map of well-known hoster/CDN ASNs drives the CDN tagging.

### 5. Present

- `app.py` serves the dashboard and a JSON API.
- `static/` is a single-page view: summary tiles per bucket, a filterable table
  of hostname → IP → bucket → owner/provider, and the hostname→IP edges.

## Authentication (`auth.py`)

MSAL for Python, **authorization-code** flow, single-tenant
(`authority = https://login.microsoftonline.com/<tenant-id>`). One app
registration; tokens acquired per resource from the cached account:

- Graph scopes: `Policy.Read.All ThreatHunting.Read.All User.Read`
- ARM scope: `https://management.azure.com/user_impersonation`

Token cache is in-memory / per-session; nothing sensitive is written to the repo
or `data/`. A source whose token or RBAC is insufficient returns
`not_authorised` and the pipeline continues.

## API (initial)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | dashboard |
| `GET` | `/auth/login` → `/auth/callback` | delegated sign-in |
| `POST` | `/api/scan` | body `{ "url": "..." }`, starts a run, returns run id |
| `GET` | `/api/scan/<id>` | run status + results (partial allowed) |
| `GET` | `/api/scan/<id>/export` | JSON export |

## Data model (`model.py`)

- `Asset` — hostname, source of discovery (subfinder / apex-pivot / seed),
  resolved IPs.
- `IpRecord` — ip, matches (azure?, mde device?, named location?), asn, provider,
  `bucket`.
- `Bucket` enum — `OWNED_MONITORED`, `OWNED_UNMONITORED`, `TRUSTED_PERIMETER`,
  `EXTERNAL_HOSTER`, `UNATTRIBUTED`, `UNRESOLVED`.
- `SourceResult` — `ok | not_authorised | error`, reason, data, fetched-at.

## Honesty rules (enforced in code, not just prompts)

- A source that can't be read is `not_authorised`/`error` with the reason;
  never counted as "clean".
- CDN/WAF IPs are labelled as such; the hidden origin is never asserted.
- Apex discovery is marked best-effort; absence is never reported as proof of
  none.
- Passive only: the target receives no packets beyond DNS resolution.

## Testing (`tests/`)

- Registrable-domain / public-suffix derivation.
- subfinder output parsing (fixture JSON).
- Matching logic: exact IP, CIDR-contains, priority order, each bucket.
- ASN classifier: CDN tagging vs unattributed.
- Source modules: mock Graph / ARM responses, including the `not_authorised`
  path.

## Dependencies (planned)

Flask, msal, requests, dnspython, tldextract (public suffix), netaddr/ipaddress
(CIDR), plus the bundled `subfinder` binary fetched by a setup step (not
committed).

## Open questions / follow-ups

- Offline IP→ASN dataset choice (bundled MaxMind-style vs a passive lookup) and
  its licence.
- Whether to persist runs to `data/` (SQLite) or keep them in-memory per
  session.
- Apex-pivot precision: CT org-name matching is noisy; may need an allow/deny
  review step before a related apex is accepted.
