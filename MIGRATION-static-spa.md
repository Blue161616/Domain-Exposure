# Migration plan: Flask backend → static single-page app

**Status:** proposal, no code written. This spells out how Domain Exposure could
run as a self-hosted static site (HTML + JS, no Python server), what moves
cleanly, and the one honest trade-off — subdomain discovery.

**Why consider it:** the valuable core is reading a tenant's own Microsoft data
and scoring exposure. That core calls Microsoft Graph and Azure Resource Manager,
both of which are reachable from a browser SPA, and the app **already** signs in
as a secretless PKCE public client (`domainexp/auth.py`). A static build drops
to "copy these files onto any web host" — no Python, no server-side secret, no
token cache to protect.

**What you give up:** subfinder's passive-source breadth. The browser cannot run
the Go binary and cannot safely hold the API keys subfinder's sources need. The
paste/import route already in the UI is the honest fallback.

---

## 1. Verdict at a glance

| Concern | Today (Flask) | Static SPA | Confidence |
|---|---|---|---|
| Sign-in | MSAL Python public client, PKCE | MSAL.js (`@azure/msal-browser`), PKCE | **High** — same app-reg model |
| Graph reads (MDE, named locations, domains) | server → `graph.microsoft.com` | browser → `graph.microsoft.com` | **High** — Graph allows SPA CORS |
| Azure Public IPs | server → `management.azure.com` (Resource Graph) | browser → `management.azure.com` | **High** — ARM allows SPA CORS |
| DNS resolution | `dnspython` | DNS-over-HTTPS (Cloudflare/Google) | **High** — DoH is CORS-enabled |
| Scoring / classification | Python (`exposure.py`, `classify.py`, …) | port to JS | **High** — pure logic, half already in JS |
| Shodan InternetDB | server → `internetdb.shodan.io` (keyless) | browser → same | **Medium** — verify CORS |
| crt.sh apex pivot | server → `crt.sh` | browser → same | **Medium** — crt.sh CORS is flaky |
| Geo map | `ip-api.com` (free, **http-only**) | blocked as mixed content | **Needs a new provider** |
| **subfinder breadth** | Go binary, ~30 passive sources | **not portable** | **Trade-off — see §6** |

---

## 2. Microsoft Entra: register the SPA

The current app is a **single-tenant public client** (no secret). Moving to a SPA
is mostly a redirect-URI platform change on the same app registration.

**Steps (Entra admin center → App registrations):**

1. Open the existing registration (the one behind `DOMAINEXP_CLIENT_ID`), or
   create a new one — **Accounts in this organizational directory only**.
2. **Authentication → Add a platform → Single-page application.**
   - Redirect URI = the static site's exact origin + path, e.g.
     `https://exposure.example.com/` and, for local dev, `http://localhost:5173/`.
   - The **SPA** platform is what enables the CORS-enabled token endpoint and
     requires PKCE. Do **not** register these as "Web" (that platform expects a
     client secret and blocks the browser token call).
   - You can remove the old `…/auth/callback` Web redirect once migrated.
3. **No client secret.** Leave it a public client. "Allow public client flows"
   (the ROPC/device-code toggle) stays **off** — not needed for SPA.
4. **API permissions (Delegated):**
   | API | Permission | Consent |
   |---|---|---|
   | Microsoft Graph | `User.Read` | user |
   | Microsoft Graph | `Policy.Read.All` | **admin** |
   | Microsoft Graph | `ThreatHunting.Read.All` | **admin** |
   | Microsoft Graph | `Domain.Read.All` | **admin** (optional — domain picker only) |
   | Azure Service Management | `user_impersonation` | user |

   These match `config.py` (`GRAPH_SCOPES`, `ARM_SCOPE`) and `auth.py` exactly.
   Click **Grant admin consent** for the tenant so the admin-consent scopes work;
   without it, the matching sources return nothing (honest "not licensed /
   not consented", never a false pass).
5. Note the **Application (client) ID** and **Directory (tenant) ID** — they go
   into the SPA config below. Neither is a secret.

**MSAL.js config (sketch):**

```js
import { PublicClientApplication } from "@azure/msal-browser";

const msal = new PublicClientApplication({
  auth: {
    clientId: "<application-client-id>",
    authority: "https://login.microsoftonline.com/<tenant-id-or-organizations>",
    redirectUri: window.location.origin + "/",
  },
  cache: { cacheLocation: "sessionStorage" }, // not localStorage: tokens die with the tab
});
await msal.initialize();

// One interactive sign-in, then silent per-resource tokens — same split as auth.py.
const GRAPH = ["User.Read", "Policy.Read.All", "ThreatHunting.Read.All"];
const ARM   = ["https://management.azure.com/user_impersonation"];
const DOMAIN = ["Domain.Read.All"];

async function tokenFor(scopes) {
  const account = msal.getAllAccounts()[0];
  try {
    const r = await msal.acquireTokenSilent({ scopes, account });
    return r.accessToken;
  } catch {
    const r = await msal.acquireTokenPopup({ scopes }); // or redirect
    return r.accessToken;
  }
}
```

Graph and ARM are different token audiences, so each gets its own
`acquireTokenSilent` — identical to `graph_token()` / `arm_token()` today.

---

## 3. The DoH resolver (replaces `dnspython`)

`discovery/resolve.py` resolves A/AAAA (and CNAME for dangling-alias detection).
In the browser this becomes a DNS-over-HTTPS fetch. Both Cloudflare and Google
send permissive CORS headers and return JSON.

```js
// A/AAAA → list of IPs. type codes: A=1, AAAA=28, CNAME=5.
async function resolveHost(host) {
  const ips = new Set();
  for (const [type, code] of [["A", 1], ["AAAA", 28]]) {
    try {
      const r = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`,
        { headers: { accept: "application/dns-json" } });
      if (!r.ok) continue;
      const j = await r.json();
      for (const a of j.Answer || []) if (a.type === code) ips.add(a.data.trim());
    } catch { /* best-effort, same as today */ }
  }
  return [...ips].sort();
}

async function cnameTarget(host) {           // only for names with no A/AAAA
  const r = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=CNAME`,
    { headers: { accept: "application/dns-json" } });
  const j = r.ok ? await r.json() : {};
  const ans = (j.Answer || []).find(a => a.type === 5);
  return ans ? ans.data.replace(/\.$/, "") : "";
}
```

- Fan out with `Promise.all` + a small concurrency cap (the pipeline already
  resolves hosts in a thread pool).
- Fallback provider: `https://dns.google/resolve?name=…&type=…` (same JSON shape,
  no custom header needed). Try Cloudflare, fall back to Google.
- The dangling-alias logic (`_flag_dangling`) is unchanged — it just consumes
  `cnameTarget`.

---

## 4. Module-by-module port map

Everything in `domainexp/` falls into one of four buckets.

### Port to JS as-is (pure logic, no network)
- `model.py` — data shapes → plain JS objects (the UI already consumes this JSON).
- `exposure.py` — ownership + MDE-status classification → JS. **Keep the honesty
  rules verbatim:** UNKNOWN with a reason, agent records at most `high`, a check
  that can't run is UNKNOWN, never a false pass.
- `classify.py` — asset-type inference → JS.
- `software_filter.py` — web-software filter → JS.
- `threats.py` (+ `threats.json`) — CVE/version matching → JS. Much is **already**
  mirrored in `index.html` (`checkAssetProfile`, `evalCustomVerdict`); this
  consolidates the server copy into the JS one.
- `asn.py` — curated CIDR → provider table. Pure prefix membership; port the
  table and the `ipaddress`-style lookup to JS (a small longest-prefix match).
- `imports.py` — the import-text parsers port to JS; `SNIPPETS` become static
  strings in the page (no `/api/snippets` round-trip).

### Replace with a browser API
- `auth.py` → MSAL.js (§2).
- `discovery/resolve.py` → DoH (§3).
- `discovery/apex.py` → registrable-domain derivation needs the Public Suffix
  List; today it uses `tldextract`'s offline snapshot. In JS, bundle a PSL
  (e.g. ship `public_suffix_list.dat` as a static asset and parse it, or vendor a
  tiny PSL lookup). The crt.sh pivot becomes a direct `fetch` (CORS caveat, §6).

### Call the same HTTPS endpoint directly from the browser
Each `sources/*` module becomes a `fetch` with a bearer token from MSAL.js:
- `sources/mde.py` → `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery`
  (the three advanced-hunting KQL queries: devices, software, vulns), Graph token.
- `sources/named_locations.py` → `GET …/identity/conditionalAccess/namedLocations`, Graph token.
- `sources/domains.py` → `GET …/v1.0/domains`, Graph (`Domain.Read.All`) token.
- `sources/azure_ips.py` → `POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources`
  (Resource Graph KQL), ARM token.
- `sources/shodan_db.py` → `GET https://internetdb.shodan.io/<ip>` (keyless).

### Needs a decision (don't straight-port)
- `geo.py` — uses `ip-api.com`'s **free, http-only** endpoint. A static site
  served over HTTPS can't call it (mixed-content block). Options: (a) drop the
  geo map; (b) swap to an HTTPS, CORS-friendly geolocation API; (c) make the map
  an optional feature that needs a user-supplied key. The map is cosmetic, so (a)
  or (c) keeps the core honest without a new dependency.

### Goes away entirely
- `app.py` — Flask routes, session, token cache. The SPA calls the APIs directly;
  there is no server to serve `/api/*`.
- `pipeline.py` — the stage order survives as a **JS orchestrator**, but the
  thread pools become `Promise.all`, and "live vs public vs import" mode is
  decided client-side from whether the user signed in / pasted exports.

---

## 5. External calls and CORS — the reality

| Endpoint | Keyed? | CORS from a browser |
|---|---|---|
| `login.microsoftonline.com` (MSAL) | no (PKCE) | ✅ designed for SPAs |
| `graph.microsoft.com` | bearer | ✅ documented SPA CORS |
| `management.azure.com` | bearer | ✅ the Azure Portal is an SPA |
| `cloudflare-dns.com` / `dns.google` | no | ✅ |
| `internetdb.shodan.io` | **no** | ⚠️ verify; keyless so a tiny proxy is acceptable if needed |
| `crt.sh` | no | ⚠️ inconsistent; may need a fallback CT source or proxy |
| `ip-api.com` (free) | no | ❌ http-only → mixed content (see §4 geo) |

"⚠️ verify" items are the honest unknowns: confirm with a one-line `fetch` test
before committing to them. None of them is the core (Graph/ARM), so a gap there
degrades enrichment, never the exposure verdict.

---

## 6. The discovery trade-off, spelled out

subfinder is the one capability that does **not** cross to the browser.

- **What subfinder does today:** passive enumeration across ~30 sources (CT logs,
  SecurityTrails, Censys, VirusTotal, Shodan, etc.). Most need API keys, and most
  do not send CORS headers. A static page can't hold those keys secretly (anyone
  who loads the page can read them) and can't reach most of those endpoints.
- **What the browser can realistically do:**
  1. **crt.sh** certificate-transparency search for the apex (CORS caveat, §5).
  2. **DoH resolution/validation** of candidate names.
  3. Optional **user-supplied keys** (SecurityTrails, Shodan) kept in
     `sessionStorage`, used only when the user pastes their own — never bundled.
- **Honest design:** in-browser discovery = crt.sh + DoH, **plus the existing
  paste/import route** (`Your public domains` + the `Get-MgDomain` snippet, and a
  "paste subfinder output" box). Anyone who wants subfinder's full breadth runs
  `subfinder -silent -d <domain>` locally and pastes the result. The UI must keep
  labelling how each name was found (`discovered via …`) and must never imply the
  list is complete — the same rule the server honours now.

**Bottom line:** the Microsoft + scoring core moves to a static SPA cleanly and
the auth model gets simpler. Discovery narrows to crt.sh + DoH in the browser,
with local subfinder + paste as the breadth fallback. That is the whole trade.

---

## 7. Suggested sequence (if we proceed)

1. **Spike the auth + one source.** MSAL.js sign-in + one Graph read (named
   locations) rendered in a throwaway page. Proves the SPA app-reg and CORS end
   to end before porting anything else.
2. **Port the pure core** (`model`, `exposure`, `classify`, `software_filter`,
   `threats`, `asn`) to JS with the existing Python tests re-expressed as JS
   tests — these are the honesty guardrails and must stay green.
3. **DoH resolver + dangling detection.**
4. **Remaining sources** (MDE, Azure IPs, domains, Shodan) behind their tokens.
5. **Discovery:** crt.sh + DoH, keep the paste/import route; decide the geo map.
6. **Delete the Flask layer** and ship as static files.

Each step is independently shippable and testable; the app keeps working as Flask
until step 6.
