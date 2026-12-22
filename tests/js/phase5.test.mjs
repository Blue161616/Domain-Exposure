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
            actionScore5, actionCsv5, pick5, OWN5, TYPE5, MDE5 };`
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
  ];
  const m = api.topMatrix5(assets, [{ id: "t" }]);
  // Columns: Ours-covered, Ours-uncovered, Microsoft 365, Ownership unclear, Partner.
  assert.deepEqual(m.groups.map(g => g.label),
    ["Ours, in Defender", "Ours, not in Defender", "Microsoft 365", "Ownership unclear", "Partner"]);
  assert.deepEqual(m.groups.map(g => g.total), [2, 2, 0, 1, 1]);   // no M365 asset in this fixture
  assert.deepEqual(m.groups.map(g => g.threats.t.unknown), [0, 1, 0, 1, 0]);
  assert.deepEqual(m.groups[0].threats.t, { confirmed: 0, needs_checking: 1, patched: 1, unknown: 0 });
  assert.equal(m.groups[4].threats.t.confirmed, 1);               // Partner column (was index 3)
  assert.equal(m.groups[0].cves, 1);
  assert.equal(m.noInventory, 1);
  assert.equal(api.mdeMatch5(assets[3], "uncovered"), true);
  assert.equal(api.mdeMatch5(assets[0], "uncovered"), false);
});

test("ownership: an on-prem 'ours' asset shows its trusted named location", () => {
  const onprem = { host: "h", ips: [{ ownership: "ours", ownership_label: "Ours",
    named_location: "HQ Milan", azure_owner_tag: "", azure_subscription_name: "" }] };
  const out = ownApi.ownershipCell(onprem);
  assert.match(out, /own-ours/);
  assert.match(out, /Trusted location · HQ Milan/);

  // An Azure owner tag is more specific and still wins over the location.
  const azure = { host: "h", ips: [{ ownership: "ours", ownership_label: "Ours",
    azure_resource_id: "pip", azure_owner_tag: "web-team", named_location: "HQ Milan" }] };
  const az = ownApi.ownershipCell(azure);
  assert.match(az, /web-team/);
  assert.doesNotMatch(az, /Trusted location/);

  // A third party never gets the location label (it isn't ours).
  const tp = { host: "h", ips: [{ ownership: "third_party", ownership_label: "Third party",
    named_location: "", asn_provider: "Cloudflare" }] };
  assert.doesNotMatch(ownApi.ownershipCell(tp), /Trusted location/);
});

test("matrix: a Microsoft 365 endpoint lands in its own column, not Partner", () => {
  const mk = (over) => ({ host: "h", ips: [{ ownership: "third_party", mde_status: "not_applicable",
    software: [], threats: { t: { verdict: "not_detected" } }, ...over }] });
  const m365 = mk({ saas_service: "Exchange Online" });
  const partner = mk({});                      // third party, no saas service
  assert.equal(api.isM365(m365), true);
  assert.equal(api.isM365(partner), false);
  const m = api.topMatrix5([m365, partner], [{ id: "t" }]);
  const byLabel = Object.fromEntries(m.groups.map(g => [g.label, g.total]));
  assert.equal(byLabel["Microsoft 365"], 1);   // the Exchange Online endpoint
  assert.equal(byLabel["Partner"], 1);         // the other third party only
});
