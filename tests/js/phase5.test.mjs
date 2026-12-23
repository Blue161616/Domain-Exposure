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
   return { topMatrix5, mdeMatch5, saasMatch5, isM365, checkAssetProfile, threatCounts5, buildActionList5, nextAction5,
            actionScore5, actionCsv5, pick5, OWN5, TYPE5, MDE5,
            mergeHosts, hostOwnerGroup, hostActionMap, riskLevel, overviewStats };`
)();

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
const detApi = new Function(
  `function esc(s){return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/"/g,"&quot;");}
   function hostedAt(r){ if(r&&r.saas_service) return r.saas_service; if(r&&r.asn_provider) return r.asn_provider; return "unknown"; }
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
});

test("risk: a host with no action item is never 'ok' when the owner is unclear", () => {
  // honesty: Unknown must not read as safe
  assert.equal(api.riskLevel(null, asset([ip({ ownership: "unclear", mde_status: "unknown" })])), "unknown");
  assert.equal(api.riskLevel(null, asset([ip({ ownership: "ours", mde_status: "covered" })])), "ok");
});

test("overview stats count affected and unchecked hosts distinctly", () => {
  const assets = [
    asset([ip({ threats: { t1: verdict("confirmed") } })], "aff"),
    asset([ip({ threats: { t2: verdict("needs_checking") } })], "chk"),
    asset([ip({ threats: { t1: verdict("patched") } })], "ok"),
  ];
  const actions = api.buildActionList5(assets, PROFILES);
  const s = api.overviewStats(assets, actions, PROFILES);
  assert.equal(s.hosts, 3);
  assert.equal(s.affected, 1);
  assert.equal(s.notChecked, 1);
  assert.equal(s.needAction, new Set(actions.map(i => i.asset)).size);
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
  assert.ok(lines[0].startsWith('"Asset","Threat","Verdict"'));
  assert.ok(lines[1].includes('"a"'));
});

test("matrix: groups cover every asset and no software means unknown, not clear", () => {
  const mk = (ownership, mde_status, verdict, software = [], extra = {}) =>
    ({ host: "h", ips: [{ ownership, mde_status, software, threats: { t: { verdict } }, ...extra }] });
  const assets = [
    mk("ours", "covered", "needs_checking", ["IIS 10.0"], { vulns: ["CVE-1"] }),
    mk("ours", "covered", "patched", [], { mde_software: ["IIS 10.0"] }),
    mk("ours", "identify_first", "not_detected"),
    mk("ours", "mde_missing", "not_detected", ["nginx 1.24"]),
    mk("unclear", "third_party", "not_detected"),
    mk("third_party", "third_party", "confirmed", ["IIS 10.0"]),
    mk("third_party", "not_applicable", "not_detected", [], { saas_service: "Exchange Online" }),
  ];
  const m = api.topMatrix5(assets, [{ id: "t" }]);
  // Columns: Internal (covered + uncovered merged), Partner (M365 merged in), Ownership unclear.
  assert.deepEqual(m.groups.map(g => g.label),
    ["Internal", "Partner", "Ownership unclear"]);
  assert.deepEqual(m.groups.map(g => g.total), [4, 2, 1]);   // M365 + the other partner share one column
  // The Defender split survives as counts on the merged Internal column.
  assert.equal(m.groups[0].mdeCovered, 2);
  assert.equal(m.groups[0].mdeUncovered, 2);
  // The Microsoft 365 / other split survives as counts on the merged Partner column (now index 1).
  assert.equal(m.groups[1].saasYes, 1);
  assert.equal(m.groups[1].saasNo, 1);
  // Verdicts aggregate across the whole Internal column; no-software assets stay unknown, not clear.
  assert.deepEqual(m.groups[0].threats.t, { confirmed: 0, needs_checking: 1, patched: 1, unknown: 1 });
  assert.deepEqual(m.groups.map(g => g.threats.t.unknown), [1, 1, 1]);
  assert.equal(m.groups[1].threats.t.confirmed, 1);               // Partner column (now index 1)
  assert.equal(m.groups[0].cves, 1);
  // noInventory is still only the in-Defender assets lacking TVM data, not every internal one.
  assert.equal(m.noInventory, 1);
  assert.equal(api.mdeMatch5(assets[3], "uncovered"), true);
  assert.equal(api.mdeMatch5(assets[0], "uncovered"), false);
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

test("matrix: a Microsoft 365 endpoint merges into Partner, split out by a tag count", () => {
  const mk = (over) => ({ host: "h", ips: [{ ownership: "third_party", mde_status: "not_applicable",
    software: [], threats: { t: { verdict: "not_detected" } }, ...over }] });
  const m365 = mk({ saas_service: "Exchange Online" });
  const partner = mk({});                      // third party, no saas service
  assert.equal(api.isM365(m365), true);
  assert.equal(api.isM365(partner), false);
  const m = api.topMatrix5([m365, partner], [{ id: "t" }]);
  const byLabel = Object.fromEntries(m.groups.map(g => [g.label, g]));
  assert.equal(byLabel["Microsoft 365"], undefined);   // no separate column any more
  const p = byLabel["Partner"];
  assert.equal(p.total, 2);                     // both third parties share the column
  assert.equal(p.saasYes, 1);                   // the Exchange Online endpoint, by tag
  assert.equal(p.saasNo, 1);                    // the other third party
});
