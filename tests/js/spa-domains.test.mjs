// Verified domains source (spa/js/sources/domains.js) — mirrors
// domainexp/sources/domains.py. No network: fetch is injected. The onmicrosoft
// default and unverified domains are dropped; a 403 is NOT_AUTHORISED, never an
// empty "no domains".
//
//   run with:  node --test tests/js/spa-domains.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { fetchVerifiedDomains, selectVerified, SOURCE_NAME } from "../../spa/js/sources/domains.js";

const resp = (status, json) => ({ status, json: async () => json });
const once = (r) => async () => r;

const VALUE = [
  { id: "Contoso.com", isVerified: true, isDefault: false },
  { id: "contoso.com", isVerified: true, isDefault: false },        // dup (case) → folded
  { id: "contoso-labs.example", isVerified: true, isDefault: false },
  { id: "unverified.example", isVerified: false, isDefault: false }, // unverified → drop
  { id: "contoso.onmicrosoft.com", isVerified: true, isDefault: true }, // tenant default → drop
];

test("selectVerified: lower-cases, dedupes, drops unverified and onmicrosoft, sorts", () => {
  assert.deepEqual(selectVerified(VALUE), ["contoso-labs.example", "contoso.com"]);
  assert.deepEqual(selectVerified([]), []);
  assert.deepEqual(selectVerified(null), []);
});

test("no token → NOT_AUTHORISED, never an empty OK", async () => {
  const { domains, result } = await fetchVerifiedDomains({ token: "" });
  assert.deepEqual(domains, []);
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /not signed in/);
  assert.equal(result.name, SOURCE_NAME);
});

test("403 → NOT_AUTHORISED (Domain.Read.All not consented)", async () => {
  const { result } = await fetchVerifiedDomains({ token: "t", fetchImpl: once(resp(403, {})) });
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /Domain\.Read\.All not consented/);
});

test("a non-403 failure → ERROR naming the status (401 is not treated as auth here)", async () => {
  const { result } = await fetchVerifiedDomains({ token: "t", fetchImpl: once(resp(401, {})) });
  assert.equal(result.status, "error");
  assert.match(result.reason, /graph returned 401/);
});

test("200 → filtered, sorted verified domains", async () => {
  const { domains, result } = await fetchVerifiedDomains({ token: "t", fetchImpl: once(resp(200, { value: VALUE })) });
  assert.equal(result.status, "ok");
  assert.equal(result.count, 2);
  assert.deepEqual(domains, ["contoso-labs.example", "contoso.com"]);
});

test("a thrown fetch → ERROR", async () => {
  const fetchImpl = async () => { throw new Error("offline"); };
  const { result } = await fetchVerifiedDomains({ token: "t", fetchImpl });
  assert.equal(result.status, "error");
  assert.match(result.reason, /offline/);
});
