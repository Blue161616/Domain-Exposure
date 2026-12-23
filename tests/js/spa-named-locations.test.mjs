// Entra named locations source (spa/js/sources/named_locations.js) — mirrors
// domainexp/sources/named_locations.py. No network: fetch is injected. Only
// trusted IP named locations contribute; a 401/403 is NOT_AUTHORISED, never an
// empty "no trusted ranges".
//
//   run with:  node --test tests/js/spa-named-locations.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { fetchTrustedNamedLocations, parseNamedLocations, SOURCE_NAME } from "../../spa/js/sources/named_locations.js";

const resp = (status, json, text = "") => ({ status, json: async () => json, text: async () => text });
const queued = (...rs) => { const q = [...rs]; const calls = []; const f = async (url, init) => { calls.push({ url, init }); return q.shift(); }; f.calls = calls; return f; };

const PAGE = {
  value: [
    { "@odata.type": "#microsoft.graph.ipNamedLocation", isTrusted: true, displayName: "HQ Amsterdam",
      ipRanges: [{ cidrAddress: "198.51.100.0/24" }, { cidrAddress: "203.0.113.0/24" }] },
    { "@odata.type": "#microsoft.graph.ipNamedLocation", isTrusted: false, displayName: "Untrusted",
      ipRanges: [{ cidrAddress: "192.0.2.0/24" }] },                         // not trusted → skip
    { "@odata.type": "#microsoft.graph.countryNamedLocation", isTrusted: true, displayName: "NL" }, // not an IP location → skip
    { "@odata.type": "#microsoft.graph.ipNamedLocation", isTrusted: true, // no displayName → default
      ipRanges: [{ cidrAddress: "" }, { cidrAddress: "10.0.0.0/8" }] },      // blank CIDR skipped
  ],
};

test("no token → NOT_AUTHORISED with a reason, never empty ranges", async () => {
  const { ranges, result } = await fetchTrustedNamedLocations({ token: "" });
  assert.deepEqual(ranges, []);
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /not signed in/);
  assert.equal(result.name, SOURCE_NAME);
});

test("403 → NOT_AUTHORISED naming Policy.Read.All", async () => {
  const { ranges, result } = await fetchTrustedNamedLocations({ token: "t", fetchImpl: queued(resp(403, {})) });
  assert.deepEqual(ranges, []);
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /Policy\.Read\.All required/);
});

test("only trusted IP locations contribute; blanks and non-IP are skipped", async () => {
  const { ranges, result } = await fetchTrustedNamedLocations({ token: "t", fetchImpl: queued(resp(200, PAGE)) });
  assert.equal(result.status, "ok");
  assert.deepEqual(ranges, [
    ["198.51.100.0/24", "HQ Amsterdam"],
    ["203.0.113.0/24", "HQ Amsterdam"],
    ["10.0.0.0/8", "trusted location"],   // default name when displayName is absent
  ]);
  assert.equal(result.count, 3);
});

test("pagination follows @odata.nextLink and concatenates", async () => {
  const p1 = { value: [{ "@odata.type": "#microsoft.graph.ipNamedLocation", isTrusted: true, displayName: "A", ipRanges: [{ cidrAddress: "1.1.1.0/24" }] }], "@odata.nextLink": "https://graph.microsoft.com/next" };
  const p2 = { value: [{ "@odata.type": "#microsoft.graph.ipNamedLocation", isTrusted: true, displayName: "B", ipRanges: [{ cidrAddress: "2.2.2.0/24" }] }] };
  const fetchImpl = queued(resp(200, p1), resp(200, p2));
  const { ranges } = await fetchTrustedNamedLocations({ token: "t", fetchImpl });
  assert.deepEqual(ranges, [["1.1.1.0/24", "A"], ["2.2.2.0/24", "B"]]);
  assert.equal(fetchImpl.calls[1].url, "https://graph.microsoft.com/next");
});

test("a 500 → ERROR keeping whatever ranges were collected", async () => {
  const { result } = await fetchTrustedNamedLocations({ token: "t", fetchImpl: queued(resp(500, {}, "nope")) });
  assert.equal(result.status, "error");
  assert.match(result.reason, /HTTP 500: nope/);
});

test("parseNamedLocations is a pure page parser", () => {
  assert.deepEqual(parseNamedLocations(PAGE), [
    ["198.51.100.0/24", "HQ Amsterdam"], ["203.0.113.0/24", "HQ Amsterdam"], ["10.0.0.0/8", "trusted location"],
  ]);
  assert.deepEqual(parseNamedLocations({}), []);
});
