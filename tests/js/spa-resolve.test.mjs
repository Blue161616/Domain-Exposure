// Tests for the static build's DNS-over-HTTPS resolver (spa/js/resolve.js).
// Pure helpers run on fixture JSON; the async resolvers run with an injected
// fetchImpl, so no DNS call is made.
//
//   run with:  node --test tests/js/spa-resolve.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { answersOfType, cnameFrom, resolveHost, cnameTarget } from "../../spa/js/resolve.js";

const sample = {
  Answer: [
    { name: "h", type: 1, data: "20.0.0.2" },
    { name: "h", type: 1, data: " 20.0.0.1 " },   // trimmed
    { name: "h", type: 1, data: "" },              // dropped
    { name: "h", type: 28, data: "2606::1" },
    { name: "h", type: 5, data: "cdn.example.net." },
  ],
};

test("answersOfType returns only the matching record type, trimmed and non-empty", () => {
  assert.deepEqual(answersOfType(sample, "A"), ["20.0.0.2", "20.0.0.1"]);
  assert.deepEqual(answersOfType(sample, "AAAA"), ["2606::1"]);
  assert.deepEqual(answersOfType({}, "A"), []);
  assert.deepEqual(answersOfType(null, "A"), []);
});

test("cnameFrom returns the de-dotted CNAME target, else empty", () => {
  assert.equal(cnameFrom(sample), "cdn.example.net");
  assert.equal(cnameFrom({ Answer: [{ type: 1, data: "20.0.0.1" }] }), "");
  assert.equal(cnameFrom({}), "");
});

test("resolveHost merges A+AAAA, sorts and de-dups", async () => {
  const fetchImpl = async (url) => {
    const type = new URL(url).searchParams.get("type");
    const body = type === "A"
      ? { Answer: [{ type: 1, data: "20.0.0.2" }, { type: 1, data: "20.0.0.1" }, { type: 1, data: "20.0.0.1" }] }
      : { Answer: [{ type: 28, data: "2606::1" }] };
    return { ok: true, json: async () => body };
  };
  assert.deepEqual(await resolveHost("h.example", { fetchImpl }),
    ["20.0.0.1", "20.0.0.2", "2606::1"]);
  assert.deepEqual(await resolveHost("", { fetchImpl }), []);
});

test("resolveHost is best-effort: provider failure yields [], never throws", async () => {
  const boom = async () => { throw new Error("network down"); };
  assert.deepEqual(await resolveHost("h.example", { fetchImpl: boom }), []);
  const notOk = async () => ({ ok: false, json: async () => ({}) });
  assert.deepEqual(await resolveHost("h.example", { fetchImpl: notOk }), []);
});

test("resolveHost falls back to the second provider when the first fails", async () => {
  const fetchImpl = async (url) => {
    if (url.startsWith("https://cloudflare-dns.com")) throw new Error("cf down");
    const type = new URL(url).searchParams.get("type");
    return { ok: true, json: async () => (type === "A" ? { Answer: [{ type: 1, data: "9.9.9.9" }] } : { Answer: [] }) };
  };
  assert.deepEqual(await resolveHost("h.example", { fetchImpl }), ["9.9.9.9"]);
});

test("cnameTarget uses the CNAME query and empties on failure", async () => {
  const ok = async () => ({ ok: true, json: async () => ({ Answer: [{ type: 5, data: "t.example." }] }) });
  assert.equal(await cnameTarget("h.example", { fetchImpl: ok }), "t.example");
  assert.equal(await cnameTarget("", { fetchImpl: ok }), "");
  const boom = async () => { throw new Error("net"); };
  assert.equal(await cnameTarget("h.example", { fetchImpl: boom }), "");
});
