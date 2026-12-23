// Azure public IPs source (spa/js/sources/azure.js) — mirrors the contract of
// domainexp/sources/azure_ips.py. No network: fetch is injected. The honesty
// rule under test — a 401/403 is NOT_AUTHORISED with a reason, never an empty OK.
//
//   run with:  node --test tests/js/spa-azure.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { fetchAzurePublicIps, parseAzureRows, SOURCE_NAME } from "../../spa/js/sources/azure.js";

// A fake Response with a given status and JSON body.
const resp = (status, json, text = "") => ({
  status,
  json: async () => json,
  text: async () => text,
});
// A fetchImpl that returns a queue of responses in order.
const queued = (...responses) => {
  const q = [...responses];
  const calls = [];
  const fn = async (url, init) => { calls.push({ url, init }); return q.shift(); };
  fn.calls = calls;
  return fn;
};

const OBJECT_ARRAY = {
  data: [
    { id: "/subscriptions/s1/.../www-pip", ip: "20.50.1.10", sub: "s1", subName: "Production", owner: "web-team", name: "www-pip" },
    { id: "/subscriptions/s1/.../api-pip", ip: "20.50.1.20", sub: "s1", subName: "Production", owner: "", name: "api-pip" },
    { id: "/subscriptions/s1/.../no-ip", ip: "", sub: "s1", subName: "Production", owner: "", name: "no-ip" }, // skipped
  ],
};

test("no token → NOT_AUTHORISED with a reason, never an empty OK", async () => {
  const { map, result } = await fetchAzurePublicIps({ token: "" });
  assert.deepEqual(map, {});
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /not signed in/);
  assert.equal(result.name, SOURCE_NAME);
});

test("403 → NOT_AUTHORISED naming Azure RBAC Reader (not an empty result)", async () => {
  const { map, result } = await fetchAzurePublicIps({ token: "t", fetchImpl: queued(resp(403, {})) });
  assert.deepEqual(map, {});
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /RBAC Reader required/);
  assert.match(result.reason, /HTTP 403/);
});

test("a 500 → ERROR carrying the status and body snippet", async () => {
  const { result } = await fetchAzurePublicIps({ token: "t", fetchImpl: queued(resp(500, {}, "boom")) });
  assert.equal(result.status, "error");
  assert.match(result.reason, /HTTP 500: boom/);
});

test("objectArray response parses into an IP-keyed map", async () => {
  const { map, result } = await fetchAzurePublicIps({ token: "t", fetchImpl: queued(resp(200, OBJECT_ARRAY)) });
  assert.equal(result.status, "ok");
  assert.equal(result.count, 2);                 // the empty-IP row is skipped
  assert.deepEqual(Object.keys(map).sort(), ["20.50.1.10", "20.50.1.20"]);
  assert.deepEqual(map["20.50.1.10"], {
    resource_id: "/subscriptions/s1/.../www-pip", subscription: "s1",
    subscription_name: "Production", owner_tag: "web-team", name: "www-pip",
  });
});

test("the columns/rows response shape is parsed too", () => {
  const data = {
    data: {
      columns: [{ name: "id" }, { name: "ip" }, { name: "sub" }, { name: "subName" }, { name: "owner" }, { name: "name" }],
      rows: [["/r/fw", "20.50.1.40", "s1", "Edge", "network-team", "fw-pip"]],
    },
  };
  const map = parseAzureRows(data);
  assert.deepEqual(map["20.50.1.40"], {
    resource_id: "/r/fw", subscription: "s1", subscription_name: "Edge",
    owner_tag: "network-team", name: "fw-pip",
  });
});

test("pagination follows $skipToken and merges pages", async () => {
  const page1 = { data: [{ id: "a", ip: "1.1.1.1", sub: "s", subName: "S", owner: "", name: "a" }], $skipToken: "NEXT" };
  const page2 = { data: [{ id: "b", ip: "2.2.2.2", sub: "s", subName: "S", owner: "", name: "b" }] };
  const fetchImpl = queued(resp(200, page1), resp(200, page2));
  const { map, result } = await fetchAzurePublicIps({ token: "t", fetchImpl });
  assert.equal(result.count, 2);
  assert.deepEqual(Object.keys(map).sort(), ["1.1.1.1", "2.2.2.2"]);
  assert.equal(fetchImpl.calls.length, 2);
  assert.match(fetchImpl.calls[1].init.body, /"\$skipToken":"NEXT"/); // second call carried the token
});

test("subscriptions, when given, are sent in the body", async () => {
  const fetchImpl = queued(resp(200, { data: [] }));
  await fetchAzurePublicIps({ token: "t", subscriptions: ["sub-a", "sub-b"], fetchImpl });
  assert.match(fetchImpl.calls[0].init.body, /"subscriptions":\["sub-a","sub-b"\]/);
});

test("a thrown fetch → ERROR, keeping whatever was collected", async () => {
  const fetchImpl = async () => { throw new Error("network down"); };
  const { result } = await fetchAzurePublicIps({ token: "t", fetchImpl });
  assert.equal(result.status, "error");
  assert.match(result.reason, /network down/);
});
