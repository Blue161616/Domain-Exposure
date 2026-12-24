// Phase 1 unit tests for the pure CVE-check logic that lives in the inline
// script of static/index.html: product aliases, alias-aware search, version
// compare, and the five-state verdict. These are extracted and evaluated
// directly from the page so the tests track the shipped code.
//
//   run with:  node --test tests/js/
//
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, "..", "..", "static", "index.html"), "utf8");

// Slice the contiguous block of pure functions (PRODUCT_ALIASES … checkAsset).
const start = html.indexOf("const PRODUCT_ALIASES");
const end = html.indexOf("function toggleCve");
assert.ok(start > 0 && end > start, "could not locate the check functions in index.html");
const src = html.slice(start, end);

const api = new Function(
  `var CHECK;${src}
   return { productMatchers, searchHit, cmpVer, labelVersion, checkAsset,
            setCheck: c => { CHECK = c; } };`
)();

const asset = (software, ports = []) => ({ ips: [{ software, mde_software: [], ports }] });

// evalCustomVerdict (saved-CVE profiles) lives outside the Phase 1 slice but
// reuses its helpers — evaluate both together so the test tracks shipped code.
const ecvSrc = html.slice(html.indexOf("function evalCustomVerdict"), html.indexOf("function applyCustomThreats"));
const custApi = new Function(`var CHECK;${src}\n${ecvSrc}\n return { evalCustomVerdict };`)();

// normDomain + parseDomainsText — the domains picker's input parser, shared by
// the paste box and the new file upload. Extracted on their own.
const domSrc = html.slice(html.indexOf("function normDomain"), html.indexOf("function setDomains"));
const domApi = new Function(`${domSrc} return { normDomain, parseDomainsText, registrableDomain, domainsFromDeviceCsv };`)();

// Trusted-location dismiss filter — pure (no DOM/localStorage). tlocKey + tlocVisible
// sit contiguously at the head of the panel block.
const tlocSrc = html.slice(html.indexOf("function tlocKey"), html.indexOf("function tlocDismissedSet"));
const tlocApi = new Function(`${tlocSrc} return { tlocKey, tlocVisible };`)();

test("aliases: IIS and Internet Information resolve to the same matcher group", () => {
  assert.deepEqual(api.productMatchers("IIS"), api.productMatchers("Internet Information"));
  assert.ok(api.productMatchers("IIS").includes("internet information services"));
});

test("acceptance 7: search 'IIS' and 'Internet Information' hit the same software", () => {
  const hay = "web01 microsoft internet information services 10.0".toLowerCase();
  assert.equal(api.searchHit(hay, "iis"), true);
  assert.equal(api.searchHit(hay, "internet information"), true);
});

test("nginx/OpenResty and Apache/httpd alias, but Tomcat is not Apache HTTP", () => {
  assert.ok(api.searchHit("f5 openresty 1.31.1.1", "nginx"));
  assert.ok(api.searchHit("apache http server 2.4.57", "apache"));
  assert.equal(api.searchHit("apache tomcat 9.0.98", "apache"), false);
});

test("cmpVer orders dotted builds numerically", () => {
  assert.equal(api.cmpVer("8.3.38", "8.3.38"), 0);
  assert.equal(api.cmpVer("8.4.10", "8.4.29"), -1);
  assert.equal(api.cmpVer("10.0.19041", "10.0.19042"), -1);
  assert.equal(api.cmpVer("2.4.57", "2.4.49"), 1);
});

test("labelVersion pulls the trailing build off a friendly label", () => {
  assert.equal(api.labelVersion("Microsoft Internet Information Services 10.0.19041"), "10.0.19041");
  assert.equal(api.labelVersion("nginx"), "");
});

test("acceptance 8: PHP 8.3.38 is patched, PHP 8.4.10 is vulnerable", () => {
  api.setCheck({ product: "PHP", fixed: "8.3.38" });
  assert.equal(api.checkAsset(asset(["PHP 8.3.38"])).state, "patched");
  api.setCheck({ product: "PHP", fixed: "8.4.29" });
  assert.equal(api.checkAsset(asset(["PHP 8.4.10"])).state, "vuln");
});

test("five-state verdict is honest about what we cannot see", () => {
  // product present, no build at all → version unknown, never patched
  api.setCheck({ product: "IIS", fixed: "10.0.19042" });
  assert.equal(api.checkAsset(asset(["Microsoft Internet Information Services"])).state, "version");
  // product below fix → vulnerable
  assert.equal(api.checkAsset(asset(["Microsoft Internet Information Services 10.0.19041"])).state, "vuln");
  // we have software, product absent → not detected
  assert.equal(api.checkAsset(asset(["nginx 1.24.0"])).state, "absent");
  // no software signal at all → not applicable (not evaluated), never safe
  assert.equal(api.checkAsset(asset([], [443])).state, "nodata");
});

test("custom CVE profile maps to the server's verdict vocabulary, honestly", () => {
  const rec = (software) => ({ software, mde_software: [] });
  const prof = { product: "nginx", fixed: "1.27.4" };
  assert.equal(custApi.evalCustomVerdict(rec(["nginx 1.26.0"]), prof).verdict, "confirmed");       // below fix
  assert.equal(custApi.evalCustomVerdict(rec(["nginx 1.27.4"]), prof).verdict, "patched");          // at fix
  assert.equal(custApi.evalCustomVerdict(rec(["nginx"]), prof).verdict, "needs_checking");          // seen, no version
  assert.equal(custApi.evalCustomVerdict(rec(["Apache httpd 2.4.57"]), prof).verdict, "not_detected"); // other sw only
  assert.equal(custApi.evalCustomVerdict(rec([]), prof).verdict, "not_applicable");                 // no signal — never safe
  // No fixed version (defender_cve style): a matched product is a candidate to confirm.
  assert.equal(custApi.evalCustomVerdict(rec(["nginx 1.26.0"]), { product: "nginx", fixed: "" }).verdict, "needs_checking");
});

test("domains parser: a Get-MgDomain CSV and a plain list yield the same domains", () => {
  // The file upload feeds the raw text straight through parseDomainsText.
  const csv = "Id,AuthenticationType,IsVerified\r\nblue16.nl,Managed,True\r\nexample.com,Managed,True\r\n";
  assert.deepEqual(domApi.parseDomainsText(csv).filter(d => d.includes(".")), ["blue16.nl", "example.com"]);
  // The "Id" header and the True/Managed cells are not domain-shaped, so they drop.
  assert.ok(!domApi.parseDomainsText(csv).includes("id"));
  // A plain one-per-line list parses identically.
  assert.deepEqual(domApi.parseDomainsText("blue16.nl\nexample.com"), ["blue16.nl", "example.com"]);
  // A URL or a wildcard is normalised to its bare registrable host.
  assert.equal(domApi.normDomain("https://www.blue16.nl/path"), "www.blue16.nl");
  assert.equal(domApi.normDomain("*.example.com"), "example.com");
});

test("registrableDomain: eTLD+1, internal suffixes and IPs dropped", () => {
  const r = domApi.registrableDomain;
  // gTLD / ccTLD → last two labels, however deep the host.
  assert.equal(r("cn.bup.ad.pvmgrp.org"), "pvmgrp.org");
  assert.equal(r("host01.example.com"), "example.com");
  assert.equal(r("sede.perfetti.it"), "perfetti.it");
  // Multi-label ccTLD second levels keep three labels.
  assert.equal(r("pc.acme.co.in"), "acme.co.in");
  assert.equal(r("pc.acme.com.tr"), "acme.com.tr");
  // Internal / reserved suffixes are not public domains.
  assert.equal(r("srv.perfettivanmelle.local"), "");
  assert.equal(r("db.vmrussia.loc"), "");
  assert.equal(r("x.rechenzentrum.lokal"), "");
  // Single label, IP address, and blank input all yield "".
  assert.equal(r("workstation"), "");
  assert.equal(r("10.1.2.3"), "");
  assert.equal(r(""), "");
});

test("domainsFromDeviceCsv: public org domains from column 1, vendor noise excluded", () => {
  // Real-shape Defender export: DeviceName is field 1; vendor names sit in later
  // columns and must NOT leak into the picker. BOM on the header is tolerated.
  const csv =
    "\uFEFFDeviceName,DeviceId,SoftwareVendor,SoftwareName\r\n" +
    "nld5.perfettivanmelle.local,1,redhat,redhat.com package\r\n" +   // internal suffix → dropped
    "cn.ad.pvmgrp.org,2,qgis,qgis.org tool\r\n" +                      // org domain, vendor in col 4
    "shop.perfettivanmelle.com,3,draw.io,draw.io app\r\n" +
    "sede.perfetti.it,4,microsoft,office\r\n" +
    "10.0.0.5,5,vendor,thing\r\n";                                     // IP-named device → dropped
  const got = domApi.domainsFromDeviceCsv(csv).sort();
  assert.deepEqual(got, ["perfetti.it", "perfettivanmelle.com", "pvmgrp.org"]);
  // Vendor domains that appear only in the software columns never show up.
  assert.ok(!got.includes("redhat.com"));
  assert.ok(!got.includes("qgis.org"));
  assert.ok(!got.includes("draw.io"));
});

test("trusted-location dismiss: reviewed stays hidden, new findings still surface", () => {
  const all = [
    { severity: "high", cidr: "1.1.1.1/32", name: "Location1", issue: "public DNS resolver (Cloudflare)" },
    { severity: "high", cidr: "10.149.126.241/32", name: "CHN-SHANGHAI", issue: "private or reserved address" },
    { severity: "low", cidr: "157.15.16.0/24", name: "IND-MANESAR", issue: "trusted under 2 names — likely a duplicate" },
  ];
  const dis = new Set([tlocApi.tlocKey(all[0])]);  // operator reviewed the Cloudflare one
  assert.deepEqual(tlocApi.tlocVisible(all, dis).map(f => f.cidr),
    ["10.149.126.241/32", "157.15.16.0/24"]);
  // A later scan brings a brand-new range: not dismissed, so it still shows.
  const next = all.concat([{ severity: "high", cidr: "8.8.8.8/32", name: "New", issue: "public DNS resolver (Google)" }]);
  const live = tlocApi.tlocVisible(next, dis);
  assert.ok(live.some(f => f.cidr === "8.8.8.8/32"));
  assert.ok(!live.some(f => f.cidr === "1.1.1.1/32"));
  // Same CIDR but a different issue is a different finding — the old key must not hide it.
  const changed = [{ severity: "high", cidr: "1.1.1.1/32", name: "Location1", issue: "over-broad range" }];
  assert.equal(tlocApi.tlocVisible(changed, dis).length, 1);
  // An empty dismissed set hides nothing.
  assert.equal(tlocApi.tlocVisible(all, new Set()).length, 3);
});
