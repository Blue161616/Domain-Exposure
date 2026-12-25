// Phase 5 unit tests for the pure "Act now" logic in static/index.html:
// per-threat counting, the ranked action list, next-action policy, and CSV.
// The block is extracted and evaluated straight from the page so the tests
// track the shipped code.
//
//   run with:  node --test tests/js/phase5.test.mjs
//
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, "..", "..", "static", "index.html"), "utf8");

// The contiguous region: THREAT_* maps + checkAssetProfile + the Phase 5 block.
const start = html.indexOf("const THREAT_CV");
const end = html.indexOf("// ==== end Phase 5 pure ====");
assert.ok(start > 0 && end > start, "could not locate the Phase 5 block in index.html");
const src = html.slice(start, end);

const api = new Function(
  `${src}
   return { isM365, checkAssetProfile, threatCounts5, buildActionList5, nextAction5,
            actionScore5, actionCsv5, pick5, OWN5, TYPE5, MDE5,
            mergeHosts, hostOwnerGroup, hostActionMap, riskLevel, overviewStats,
            assetSignal, assetExploitState, riskyPorts, dedupSoftware, modeSubtitle,
            summarizeActions, rankThreatCards };`
)();

// The web-services gate — isWebFacing and its helpers. Extract the self-contained
// WEB_PORTS block (sits above buildAssets) so the test tracks the shipped rule.
const webSrc = html.slice(html.indexOf("const WEB_PORTS ="), html.indexOf("function buildAssets"));
const webApi = new Function(`${webSrc} return { hasWebPort, hasAnyPort, isWebFacing };`)();

// The Unresolved-tab gate — dangling CNAMEs (takeover risk) only.
const unrSrc = html.slice(html.indexOf("function unresolvedRisky"), html.indexOf("function tabBar"));
const unrApi = new Function(`${unrSrc} return { unresolvedRisky };`)();

// The live Overview diagram's pure data mapper (classifiers injected).
const heroSrc = html.slice(html.indexOf("function heroSubLabel"), html.indexOf("function heroFromRun"));
const heroApi = new Function(`${heroSrc} return { heroSubLabel, heroHostName, heroRows, heroEnvLabel };`)();

// "Where it lives" resolver (SaaS → Azure → named location → ASN → geo → unknown).
const hostedSrc = html.slice(html.indexOf("function hostedAt"), html.indexOf("function shodanHostLine"));
const hostedApi = new Function(`${hostedSrc} return { hostedAt };`)();

// ownershipCell sits just before the Phase 5 block; extract it on its own, with
// a plain esc() stub (the real esc lives further down the page).
const ownSrc = html.slice(html.indexOf("const OWN_PRIORITY"), html.indexOf("function typeCell"));
const ownApi = new Function(
  `function esc(s){return String(s==null?"":s);}
   function hostedAt(r){return (r&&r.asn_provider)||"";}
   ${ownSrc}
   return { ownershipCell };`
)();

// assetDetail + sevClass — the click-to-expand detail panel. Extract from
// sevClass (skips toggleAsset, which touches the DOM) to renderTable.
const detSrc = html.slice(html.indexOf("function sevClass"), html.indexOf("function renderTable"));
// assetDetail calls dedupSoftware (defined in the Phase-5 pure block, above this
// slice) — inject it and its version regexes so the extract resolves.
const vreSrc = html.slice(html.indexOf("const _VER_RE"), html.indexOf("function assetSignal"));
const dedupSrc = html.slice(html.indexOf("function dedupSoftware"), html.indexOf("// One exploit verdict per asset"));
const detApi = new Function(
  `function esc(s){return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/"/g,"&quot;");}
   function hostedAt(r){ if(r&&r.saas_service) return r.saas_service; if(r&&r.asn_provider) return r.asn_provider; return "unknown"; }
   ${vreSrc}
   ${dedupSrc}
   ${detSrc}
   return { assetDetail, sevClass };`
)();

// ── synthetic fixtures ──────────────────────────────────────────────────────
const verdict = (v, over = {}) => ({ verdict: v, label: v, evidence: `ev-${v}`, exploited: false, cve: "", ...over });
function ip(over = {}) {
  return {
    ownership: "ours", asset_type: "windows_host", mde_status: "covered",
    ports: [443], mde_internet_facing: false, software: [], mde_software: [],
    azure_owner_tag: "", azure_subscription_name: "", asn_provider: "", geo_org: "",
    threats: {}, ...over,
  };
}
const asset = (ips, host = "host.example") => ({ host, ips });

const PROFILES = [
  { id: "t1", name: "ThreatOne", cve: "CVE-1", exploited: true, fix_date: "2026-12-08" },
  { id: "t2", name: "ThreatTwo", cve: "CVE-2", exploited: false, fix_date: "2026-12-10" },
];

test("acceptance 10: a threat tile's count equals the assets that filter reveals", () => {
  const assets = [
    asset([ip({ threats: { t1: verdict("confirmed"), t2: verdict("patched") } })], "a"),
    asset([ip({ threats: { t1: verdict("confirmed"), t2: verdict("not_detected") } })], "b"),
    asset([ip({ threats: { t1: verdict("needs_checking"), t2: verdict("patched") } })], "c"),
  ];
  const counts = api.threatCounts5(assets, PROFILES);
  // the count is produced by the SAME predicate the inventory filter uses
  for (const p of PROFILES) for (const v of ["confirmed", "needs_checking", "patched"]) {
    const rows = assets.filter(a => api.checkAssetProfile(a, p.id).state === v).length;
    assert.equal(counts[p.id][v], rows, `${p.id}/${v} count must equal rows`);
  }
  assert.equal(counts.t1.confirmed, 2);
  assert.equal(counts.t1.needs_checking, 1);
  assert.equal(counts.t2.patched, 2);
});

test("ranking: exploited-confirmed, then confirmed, then needs-checking, then coverage", () => {
  const assets = [
    asset([ip({ threats: { t2: verdict("needs_checking") } })], "need"),
    asset([ip({ ownership: "ours", mde_status: "mde_missing", threats: {} })], "gap"),
    asset([ip({ threats: { t1: verdict("confirmed", { exploited: true }) } })], "kev"),
    asset([ip({ threats: { t2: verdict("confirmed") } })], "conf"),
  ];
  const order = api.buildActionList5(assets, PROFILES).map(i => i.asset);
  assert.deepEqual(order, ["kev", "conf", "need", "gap"]);
});

test("a dangling alias becomes an Act-now takeover item", () => {
  const items = api.buildActionList5([], [], [
    { hostname: "demo-takeover.blue16.nl", cname: "bucket.s3.amazonaws.com", discovered_via: "dns" },
  ]);
  assert.equal(items.length, 1);
  assert.equal(items[0].state, "takeover");
  assert.equal(items[0].verdict, "Takeover risk");
  assert.equal(items[0].asset, "demo-takeover.blue16.nl");
  assert.equal(items[0].nextAction, "Remove the DNS record or reclaim the target");
});

test("a takeover risk outranks a coverage gap", () => {
  const assets = [asset([ip({ ownership: "ours", mde_status: "mde_missing", threats: {} })], "gap")];
  const dangling = [{ hostname: "t.blue16.nl", cname: "x.s3.amazonaws.com" }];
  const order = api.buildActionList5(assets, PROFILES, dangling).map(i => i.asset);
  assert.deepEqual(order, ["t.blue16.nl", "gap"]);
});

test("summarizeActions: groups by action, counts hosts, collects real owners, ranks", () => {
  const assets = [
    asset([ip({ threats: { t1: verdict("confirmed", { exploited: true }) }, azure_owner_tag: "Web team" })], "a"),
    asset([ip({ threats: { t1: verdict("confirmed", { exploited: true }) }, azure_owner_tag: "App team" })], "b"),
    asset([ip({ ownership: "ours", mde_status: "mde_missing", threats: {} })], "gap"),
  ];
  const groups = api.summarizeActions(api.buildActionList5(assets, PROFILES));
  // top group: the exploited patch action, two hosts, both owners, exploited flag
  assert.equal(groups[0].count, 2);
  assert.equal(groups[0].exploited, true);
  assert.deepEqual([...groups[0].owners].sort(), ["App team", "Web team"]);
  assert.deepEqual([...groups[0].keys].sort(), ["a", "b"]);
  // coverage is a separate, lower-ranked action with no owner invented
  const cov = groups.find(g => g.action === "Onboard to Defender (MDE)");
  assert.equal(cov.count, 1);
  assert.deepEqual(cov.owners, []);
  assert.ok(groups[0].score > cov.score);
});

test("rankThreatCards: exploited first, then most affected, then most to-check", () => {
  const counts = {
    a: { confirmed: 0, needs_checking: 2 },
    b: { confirmed: 1, needs_checking: 0 },
    c: { confirmed: 0, needs_checking: 9 },
    d: { confirmed: 0, needs_checking: 0 },
  };
  const profiles = [
    { id: "a", name: "Alpha", exploited: false },
    { id: "b", name: "Bravo", exploited: false },
    { id: "c", name: "Charlie", exploited: true },  // exploited wins outright
    { id: "d", name: "Delta", exploited: false },
  ];
  const order = api.rankThreatCards(profiles, counts).map(p => p.id);
  // c exploited → first; then b (1 confirmed) outranks a (2 to-check); d last
  assert.deepEqual(order, ["c", "b", "a", "d"]);
});

test("rankThreatCards: among exploited, a real footprint beats zero presence", () => {
  const counts = { found: { patched: 2 }, empty: {} };
  const profiles = [
    { id: "empty", name: "Aaa (zero presence)", exploited: true },  // alpha-first, but nothing here
    { id: "found", name: "Zzz (2 patched)", exploited: true },       // found + fixed
  ];
  const order = api.rankThreatCards(profiles, counts).map(p => p.id);
  assert.deepEqual(order, ["found", "empty"]);  // presence wins despite the later name
});

test("rankThreatCards: ties break by name, missing counts treated as zero", () => {
  const profiles = [{ id: "z", name: "Zeta" }, { id: "y", name: "Yankee" }];
  const order = api.rankThreatCards(profiles, {}).map(p => p.id);
  assert.deepEqual(order, ["y", "z"]);  // no counts → equal → alphabetical
});

test("actionCsv5: Risk column first, matching the page's risk label", () => {
  const items = api.buildActionList5(
    [asset([ip({ threats: { t1: verdict("confirmed", { exploited: true }) } })], "a")], PROFILES);
  const [head, row] = api.actionCsv5(items).split("\r\n");
  assert.equal(head, '"Risk","Asset","Finding","Verdict","Evidence","Owner","Next action"');
  assert.match(row, /^"Critical","a"/);  // exploited-confirmed → "Critical", same word the page shows
});

// ── Row overview: host merge, owner grouping, per-host risk, conclusion ──────
test("names that share an address merge into one host", () => {
  const assets = [
    asset([ip({ ip: "1.1.1.1" })], "www.ex"),
    asset([ip({ ip: "1.1.1.1" })], "ex"),          // same IP → one host
    asset([ip({ ip: "2.2.2.2" })], "api.ex"),      // different IP → its own host
  ];
  const merged = api.mergeHosts(assets);
  assert.equal(merged.length, 2);
  const shared = merged.find(h => h.ips.some(r => r.ip === "1.1.1.1"));
  assert.deepEqual(shared.names.sort(), ["ex", "www.ex"]);
  assert.equal(shared.host, "ex");             // apex (fewest labels) is the representative
});

test("heroSubLabel: strips the apex, apex itself is @, foreign names shown whole", () => {
  assert.equal(heroApi.heroSubLabel("www.blue16.nl", "blue16.nl"), "www");
  assert.equal(heroApi.heroSubLabel("a.b.contoso.example", "contoso.example"), "a.b");
  assert.equal(heroApi.heroSubLabel("blue16.nl", "blue16.nl"), "@");
  assert.equal(heroApi.heroSubLabel("WWW.Blue16.NL.", "blue16.nl"), "www");
  assert.equal(heroApi.heroSubLabel("other.com", "blue16.nl"), "other.com");
  assert.equal(heroApi.heroSubLabel("", "blue16.nl"), "");
});

test("heroHostName: subdomain, else Defender device name, else '(no name)'", () => {
  assert.equal(heroApi.heroHostName({ host: "www.blue16.nl" }, "blue16.nl"), "www");
  // No DNS name but Defender knows the box → show the device name, not "(no name)".
  assert.equal(heroApi.heroHostName({ ips: [{ ip: "45.11.20.99", mde_device: "SRV-LEGACY01" }] }, "blue16.nl"), "SRV-LEGACY01");
  // First populated device name across the IPs wins.
  assert.equal(heroApi.heroHostName({ ips: [{ ip: "1.1.1.1" }, { ip: "2.2.2.2", mde_device: "DC01" }] }, "blue16.nl"), "DC01");
  // Truly nameless (no host, no device) → the honest placeholder.
  assert.equal(heroApi.heroHostName({ ips: [{ ip: "45.11.20.7" }] }, "blue16.nl"), "(no name)");
});

test("hostedAt: an Entra named-location IP lives on-premises, not 'unknown'", () => {
  // In a trusted named location → your own perimeter, ranked above the transit ISP.
  assert.equal(hostedApi.hostedAt({ named_location: "HQ Amsterdam" }), "On-premises");
  assert.equal(hostedApi.hostedAt({ named_location: "HQ Amsterdam", asn_provider: "KPN" }), "On-premises");
  // Azure stays more specific than the perimeter label.
  assert.equal(hostedApi.hostedAt({ azure_resource_id: "/sub/x", named_location: "HQ" }), "Microsoft Azure");
  // No owned/trusted signal and no hoster → honest unknown.
  assert.equal(hostedApi.hostedAt({ asn_provider: "KPN" }), "KPN");
  assert.equal(hostedApi.hostedAt({}), "unknown");
});

test("heroEnvLabel: fills the whole 'where it lives · who owns it' column", () => {
  assert.equal(heroApi.heroEnvLabel("On-premises", "owned"), "On-premises · Owned");
  assert.equal(heroApi.heroEnvLabel("Microsoft Azure", "hosted"), "Microsoft Azure · Partner");
  assert.equal(heroApi.heroEnvLabel("", "unknown"), "unknown · Unknown owner");
  assert.equal(heroApi.heroEnvLabel("Cloudflare", "nope"), "Cloudflare");  // unknown bucket key → where-it-lives only
});

test("heroRows: named + any exploited host (nameless uses device name), worst-first, capped", () => {
  const a = (host, group, ip, exploit) => ({ host, ips: [{ ip }], _g: group, _x: exploit });
  const assets = [
    a("shop.blue16.nl", "partner", "203.0.113.5", false),
    a("www.blue16.nl", "internal", "20.50.1.10", true),         // owned + exploited → first
    { ips: [{ ip: "45.11.20.99", mde_device: "SRV-LEGACY01" }], _g: "unknown", _x: true },  // no DNS name, but Defender-known → device name
    a("vpn.blue16.nl", "internal", "192.0.2.10", false),
    { ips: [{ ip: "45.11.20.7" }], _g: "unknown", _x: false },  // nameless + clean → dropped
    a("legacy.blue16.nl", "unknown", "45.11.20.8", false),
  ];
  const rows = heroApi.heroRows(assets, "blue16.nl", { group: x => x._g, exploit: x => x._x, env: () => "Azure" });
  // Exploited first (owned before unknown among them); the nameless exploited host
  // is surfaced by its Defender device name; the nameless clean IP is dropped.
  assert.deepEqual(rows.map(r => r.sub), ["www", "SRV-LEGACY01", "vpn", "shop", "legacy"]);
  assert.equal(rows[0].own, "owned");
  assert.equal(rows[1].sub, "SRV-LEGACY01");
  assert.equal(rows[1].exploit, true);
  assert.ok(!rows.some(r => r.ip === "45.11.20.7"));  // nameless + not exploited is not drawn
  assert.equal(rows.find(r => r.sub === "shop").own, "hosted");
  assert.equal(heroApi.heroRows(assets, "blue16.nl", { group: x => x._g, exploit: x => x._x, env: () => "" }, 2).length, 2);
});

test("unresolvedRisky: keeps dangling CNAMEs, drops plain non-resolving names", () => {
  const hosts = [
    { hostname: "a.example.com", ips: [], dangling: true, cname: "gone.cloudapp.net" },
    { hostname: "b.example.com", ips: [] },        // no A/AAAA, not dangling → noise, dropped
    { hostname: "c.example.com", ips: [{}] },      // has an address — not an unresolved name
  ];
  // Only the takeover-risk name survives; the dead no-record name is dropped.
  assert.deepEqual(unrApi.unresolvedRisky(hosts).map(h => h.hostname), ["a.example.com"]);
  assert.equal(unrApi.unresolvedRisky([]).length, 0);
  assert.equal(unrApi.unresolvedRisky(undefined).length, 0);
});

test("isWebFacing: only web services stay — RDP/SSH-only and owned non-web drop", () => {
  const h = (over) => ({ host: "www.example.com", ips: [{ ports: [], ...over }] });
  const bare = (over) => ({ host: "", ips: [{ ports: [], ...over }] });
  // Kept: a web port on any IP (standard or the recognised alt-web ports).
  assert.equal(webApi.isWebFacing(h({ ports: [443] })), true);
  assert.equal(webApi.isWebFacing(bare({ ports: [80] })), true);
  assert.equal(webApi.isWebFacing(h({ ports: [8443] })), true);
  // Kept: a name that resolved but no port was seen — unknown, not proven non-web.
  assert.equal(webApi.isWebFacing(h({ ports: [] })), true);
  // Dropped: only non-web ports, even on a named host (RDP + SSH + MySQL).
  assert.equal(webApi.isWebFacing(h({ ports: [22, 3306, 3389] })), false);
  // Dropped: owned/monitored boxes no longer earn a row on non-web ports alone —
  // those belong to the operator's dedicated port tool.
  assert.equal(webApi.isWebFacing(bare({ owned: true, ports: [3389] })), false);
  assert.equal(webApi.isWebFacing(bare({ ownership: "ours", ports: [] })), false);
  // Dropped: a bare IP with nothing web (no hostname, no web port).
  assert.equal(webApi.isWebFacing(bare({ ports: [25] })), false);
});

test("owner grouping maps ownership to Internal / Partner / Unknown", () => {
  assert.equal(api.hostOwnerGroup(asset([ip({ ownership: "ours" })])), "internal");
  assert.equal(api.hostOwnerGroup(asset([ip({ ownership: "third_party" })])), "partner");
  assert.equal(api.hostOwnerGroup(asset([ip({ ownership: "unclear" })])), "unknown");
});

test("risk: exploited-confirmed is critical, takeover high, needs-checking a check", () => {
  assert.equal(api.riskLevel({ state: "confirmed", exploited: true }), "crit");
  assert.equal(api.riskLevel({ state: "confirmed", exploited: false }), "high");
  assert.equal(api.riskLevel({ state: "takeover" }), "high");
  assert.equal(api.riskLevel({ state: "needs_checking" }), "med");
  assert.equal(api.riskLevel({ state: "coverage" }), "low");
  assert.equal(api.riskLevel({ state: "identify" }), "unknown");  // coverage unconfirmed
});

test("riskyPorts: flags db/ftp/ssh/rdp, lets a mail host keep mail ports", () => {
  assert.deepEqual(api.riskyPorts(asset([ip({ ports: [443] })])), []);         // web only
  assert.deepEqual(api.riskyPorts(asset([ip({ ports: [443, 3306, 21] })])), [21, 3306]); // MariaDB + FTP
  // a mail host may expose SMTP/IMAP; the DB port is still flagged
  const mail = asset([ip({ ports: [25, 993, 3306], mde_device: "MAIL01" })], "mx.example");
  assert.deepEqual(api.riskyPorts(mail), [3306]);
});

test("risk: OK is earned — assessed, no finding, no risky port, no CVE", () => {
  // honesty: Unknown / exposed / CVE'd must never read green
  assert.equal(api.riskLevel(null, asset([ip({ ownership: "unclear", mde_status: "unknown" })])), "unknown");
  const clean = ip({ ownership: "ours", mde_status: "covered", ports: [443], software: ["nginx 1.24.0"] });
  assert.equal(api.riskLevel(null, asset([clean])), "ok");
  // a risky port, a known CVE, or an unknown version each block OK
  assert.equal(api.riskLevel(null, asset([ip({ ...clean, ports: [443, 3306] })])), "ports");
  assert.equal(api.riskLevel(null, asset([ip({ ...clean, vulns: ["CVE-2026-1"] })])), "cve");
  assert.equal(api.riskLevel(null, asset([ip({ ...clean, software: ["nginx"] })])), "notassessed");
});

test("assetSignal: software + version means assessable, else not", () => {
  assert.equal(api.assetSignal(asset([ip({ software: [] })])).assessed, false);
  assert.equal(api.assetSignal(asset([ip({ software: ["IIS"] })])).assessed, false);   // no version
  assert.equal(api.assetSignal(asset([ip({ software: ["IIS 10.0"] })])).assessed, true);
  assert.equal(api.assetSignal(asset([ip({ mde_software: ["nginx 1.22.1"] })])).assessed, true);
});

test("dedupSoftware: collapses a product to its most specific label", () => {
  assert.deepEqual(api.dedupSoftware(["IIS", "IIS 10.0"]), ["IIS 10.0"]);
  assert.deepEqual(api.dedupSoftware(["Microsoft IIS 10.0", "Microsoft IIS 10.0.19041"]),
    ["Microsoft IIS 10.0.19041"]);
  assert.deepEqual(api.dedupSoftware(["nginx", "Apache HTTP Server 2.4.67", "nginx 1.24.0"]),
    ["nginx 1.24.0", "Apache HTTP Server 2.4.67"]);
  assert.deepEqual(api.dedupSoftware([]), []);
  assert.deepEqual(api.dedupSoftware(["", "  ", "IIS 10.0"]), ["IIS 10.0"]);  // skips blanks
});

test("modeSubtitle: honest mode label + dates, never 'live' for an import", () => {
  const ago = () => "7 days ago";
  assert.equal(api.modeSubtitle({ apex: "x.com", source_mode: "demo", created_at: 1700000000 }, {}, ago),
    "x.com · Demo · scanned 2023-11-14");
  assert.equal(api.modeSubtitle({ apex: "x.com", source_mode: "live", created_at: 0 }, {}, ago),
    "x.com · Live asset inventory");  // created_at 0 → no date; import-only export age omitted
  assert.equal(api.modeSubtitle({ apexes: ["a.io"], source_mode: "import", created_at: 1700000000 }, { f: 111 }, ago),
    "a.io · Imported inventory · scanned 2023-11-14 · exports from 7 days ago");
});

test("assetExploitState: one bucket per asset, unknown version is not clear", () => {
  const S = (over) => api.assetExploitState(asset([ip(over)]), PROFILES);
  assert.equal(S({ threats: { t1: verdict("confirmed") }, software: ["iis 10.0"] }), "confirmed");
  assert.equal(S({ threats: { t2: verdict("needs_checking") }, software: ["iis"] }), "needs_checking");
  assert.equal(S({ threats: { t1: verdict("patched") }, software: ["apache 2.4.67"] }), "clear");
  assert.equal(S({ software: [], mde_software: [] }), "not_assessed");
  assert.equal(S({ threats: { t1: verdict("patched") }, software: ["iis"] }), "not_assessed"); // no version
});

test("overview stats: each host in exactly one exploit bucket", () => {
  const assets = [
    asset([ip({ threats: { t1: verdict("confirmed") }, software: ["nginx 1.20.0"] })], "aff"),
    asset([ip({ threats: { t2: verdict("needs_checking") }, software: ["iis 10.0"] })], "chk"),
    asset([ip({ threats: { t1: verdict("patched") }, software: ["apache 2.4.67"] })], "ok"),
    asset([ip({ software: [], mde_software: [] })], "blind"),
  ];
  const actions = api.buildActionList5(assets, PROFILES);
  const s = api.overviewStats(assets, actions, PROFILES);
  assert.equal(s.hosts, 4);
  assert.equal(s.confirmedAffected, 1);
  assert.equal(s.toVerify, 1);
  assert.equal(s.notAssessed, 1);
  assert.equal(s.needAction, new Set(actions.map(i => i.asset)).size);
});

test("overview stats: noConfirmedCoverage counts owned, unconfirmed hosts only", () => {
  const assets = [
    asset([ip({ ownership: "ours", mde_status: "identify_first", software: ["iis 10.0"] })], "a"),
    asset([ip({ ownership: "ours", mde_status: "covered", software: ["iis 10.0"] })], "b"),
    asset([ip({ ownership: "third_party", mde_status: "mde_missing", software: ["iis 10.0"] })], "c"),
  ];
  const s = api.overviewStats(assets, api.buildActionList5(assets, PROFILES), PROFILES);
  assert.equal(s.noConfirmedCoverage, 1);  // only the owned, identify_first host
});

test("next action: network device with an exploited CVE gets the vendor-patch step", () => {
  const a = asset([ip({ asset_type: "network_device", threats: { t1: verdict("confirmed", { exploited: true }) } })], "fw");
  const [item] = api.buildActionList5([a], [PROFILES[0]]);
  assert.equal(item.nextAction, "Apply vendor patch (exploited)");
});

test("next action: a third party is always 'request confirmation from hoster'", () => {
  const a = asset([ip({ ownership: "third_party", mde_status: "third_party", threats: { t1: verdict("confirmed") } })], "ext");
  const [item] = api.buildActionList5([a], [PROFILES[0]]);
  assert.equal(item.nextAction, "Request confirmation from hoster");
});

test("coverage gap: owned + no MDE and no threat → onboard to Defender", () => {
  const a = asset([ip({ ownership: "ours", mde_status: "mde_missing", threats: {} })], "bare");
  const items = api.buildActionList5([a], PROFILES);
  assert.equal(items.length, 1);
  assert.equal(items[0].state, "coverage");
  assert.equal(items[0].nextAction, "Onboard to Defender (MDE)");
});

test("a confirmed host carries the fix date in its next action", () => {
  const a = asset([ip({ threats: { t2: verdict("confirmed") } })], "h");
  const [item] = api.buildActionList5([a], [PROFILES[1]]);
  assert.equal(item.nextAction, "Patch now — fix 2026-12-10");
});

test("patched / not-detected assets never appear in the action list", () => {
  const assets = [
    asset([ip({ threats: { t1: verdict("patched"), t2: verdict("not_detected") }, mde_status: "covered" })], "clean"),
  ];
  assert.equal(api.buildActionList5(assets, PROFILES).length, 0);
});

test("CSV has a header plus one row per action, fields quoted", () => {
  const assets = [
    asset([ip({ threats: { t1: verdict("confirmed") } })], "a"),
    asset([ip({ threats: { t2: verdict("needs_checking") } })], "b"),
  ];
  const items = api.buildActionList5(assets, PROFILES);
  const csv = api.actionCsv5(items);
  const lines = csv.split("\r\n");
  assert.equal(lines.length, items.length + 1);
  assert.ok(lines[0].startsWith('"Risk","Asset","Finding","Verdict"'));
  assert.ok(lines[1].includes('"a"'));
});

test("ownership: the table cell is the pill alone — details move to the panel", () => {
  const onprem = { host: "h", ips: [{ ownership: "ours", ownership_label: "Internal",
    named_location: "HQ Milan", azure_subscription_name: "VS Enterprise" }] };
  const out = ownApi.ownershipCell(onprem);
  assert.match(out, /own-ours/);
  assert.match(out, /Internal/);
  // The subscription / location no longer clutter the ownership column.
  assert.doesNotMatch(out, /Trusted location/);
  assert.doesNotMatch(out, /VS Enterprise/);
});

test("detail: the named location and subscription now live in the panel", () => {
  const onprem = { host: "h", ips: [{ ownership: "ours", ownership_label: "Internal",
    asset_type_label: "Unknown", named_location: "HQ Milan", azure_subscription_name: "VS Enterprise",
    azure_owner_tag: "platform-team", mde_vulns: [], vulns: [], software: ["nginx 1.24"], mde_software: [] }] };
  const out = detApi.assetDetail(onprem);
  assert.match(out, /Named location/);
  assert.match(out, /HQ Milan/);
  assert.match(out, /Subscription/);
  assert.match(out, /VS Enterprise/);
  assert.match(out, /platform-team/);
});

test("detail: CVEs are listed from both sources, never conflated", () => {
  const a = { host: "h", dns: "", ips: [{
    ownership: "ours", mde_vulns: [{ cve: "CVE-2026-105519", software: "Internet Information Services",
      version: "10.0.19041", severity: "Critical" }],
    vulns: ["CVE-2021-41773"], software: ["Apache 2.4.49"], mde_software: ["IIS 10.0.19041"] }] };
  const out = detApi.assetDetail(a);
  assert.match(out, /Known CVEs \(2\)/);
  assert.match(out, /CVE-2026-105519/);
  assert.match(out, /10\.0\.19041/);
  assert.match(out, /sev-critical/);
  assert.match(out, /CVE-2021-41773/);
  assert.match(out, /Defender/);
  assert.match(out, /Shodan/);
});

test("detail: honest when no CVEs — version unknown vs matched-and-clear", () => {
  // Software seen, no CVE matched → clear, muted.
  const seen = { host: "h", ips: [{ ownership: "ours", mde_vulns: [], vulns: [],
    software: ["nginx 1.24.0"], mde_software: [] }] };
  const s = detApi.assetDetail(seen);
  assert.match(s, /No known CVEs matched/);
  assert.doesNotMatch(s, /can't rule out/);

  // No software signal at all → honestly cannot rule out.
  const blind = { host: "h", ips: [{ ownership: "ours", mde_vulns: [], vulns: [],
    software: [], mde_software: [] }] };
  const b = detApi.assetDetail(blind);
  assert.match(b, /can't rule out CVEs/);
});

test("sevClass maps only the known Defender levels, else unknown", () => {
  assert.equal(detApi.sevClass("Critical"), "sev-critical");
  assert.equal(detApi.sevClass("high"), "sev-high");
  assert.equal(detApi.sevClass(""), "sev-unknown");
  assert.equal(detApi.sevClass("bogus"), "sev-unknown");
});

test("a Microsoft 365 endpoint is recognised as Microsoft-run SaaS", () => {
  const mk = (over) => ({ host: "h", ips: [{ ownership: "third_party", ...over }] });
  assert.equal(api.isM365(mk({ saas_service: "Exchange Online" })), true);
  assert.equal(api.isM365(mk({})), false);
});
