// Auth config — the pure, browser-free parts of spa/js/auth.js. The MSAL runtime
// (sign-in, token acquisition) needs a browser and a real tenant, so it is not
// unit-tested here; this covers the config builder and the scope definitions,
// which mirror domainexp/config.py and auth.py.
//
//   run with:  node --test tests/js/spa-auth.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  buildMsalConfig, authorityFor, isConfigured,
  LOGIN_SCOPES, GRAPH_SCOPES, DOMAIN_SCOPES, ARM_SCOPES,
} from "../../spa/js/auth.js";

test("authorityFor pins to the single tenant", () => {
  assert.equal(authorityFor("11111111-2222-3333-4444-555555555555"),
    "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555");
  assert.equal(authorityFor(""), "https://login.microsoftonline.com/organizations");
});

test("buildMsalConfig returns null until both IDs are present", () => {
  assert.equal(buildMsalConfig(null), null);
  assert.equal(buildMsalConfig({}), null);
  assert.equal(buildMsalConfig({ clientId: "c" }), null);
  assert.equal(buildMsalConfig({ tenantId: "t" }), null);
});

test("buildMsalConfig maps the deployer config to MSAL options", () => {
  const cfg = buildMsalConfig({ clientId: "client-123", tenantId: "tenant-abc" },
    "https://blue16.nl/Domain-Posture.html");
  assert.equal(cfg.auth.clientId, "client-123");
  assert.equal(cfg.auth.authority, "https://login.microsoftonline.com/tenant-abc");
  assert.equal(cfg.auth.redirectUri, "https://blue16.nl/Domain-Posture.html");
  assert.equal(cfg.cache.cacheLocation, "sessionStorage"); // not localStorage — token hygiene
});

test("an explicit redirectUri overrides the page URL", () => {
  const cfg = buildMsalConfig(
    { clientId: "c", tenantId: "t", redirectUri: "https://example.test/app.html" },
    "http://localhost:8099/Domain-Posture.html");
  assert.equal(cfg.auth.redirectUri, "https://example.test/app.html");
});

test("isConfigured is false with no window/config (never a silent half-setup)", () => {
  assert.equal(isConfigured(), false);
});

test("scopes mirror auth.py exactly", () => {
  assert.deepEqual(LOGIN_SCOPES, ["User.Read"]);
  assert.deepEqual(GRAPH_SCOPES, ["Policy.Read.All", "ThreatHunting.Read.All"]);
  assert.deepEqual(DOMAIN_SCOPES, ["Domain.Read.All"]);
  assert.deepEqual(ARM_SCOPES, ["https://management.azure.com/user_impersonation"]);
});
