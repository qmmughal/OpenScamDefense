import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  addSiteException,
  evaluateNavigationUrl,
  findSuspiciousLinks,
  inspectLoginFormMetadata,
  matchLocalIntelCache,
  removeSiteException,
} from "../src/protection.js";

const EXT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("opt-in navigation protection respects default off state and site exceptions", () => {
  const phishingUrl = "https://paypa1-verify.xyz/signin";

  const offRes = evaluateNavigationUrl(phishingUrl, { enabled: false });
  assert.equal(offRes.checked, false);
  assert.equal(offRes.action, "allow");

  const onRes = evaluateNavigationUrl(phishingUrl, { enabled: true });
  assert.equal(onRes.checked, true);
  assert.equal(onRes.action, "warn_interstitial");

  const allowedSites = addSiteException(phishingUrl, []);
  const allowedRes = evaluateNavigationUrl(phishingUrl, { enabled: true, allowedSites });
  assert.equal(allowedRes.bypassedByUserException, true);
  assert.equal(allowedRes.action, "allow");

  const removed = removeSiteException(phishingUrl, allowedSites);
  assert.equal(removed.length, 0);
});

test("local offline intel cache matching and suspicious link detection work without network", () => {
  const intel = ["evil-drop-cache.org"];
  const hit = matchLocalIntelCache("https://login.evil-drop-cache.org/auth", intel);
  assert.equal(hit.matched, true);
  assert.equal(hit.matchedDomain, "evil-drop-cache.org");

  const flagged = findSuspiciousLinks(
    ["https://www.paypal.com/signin", "https://login.evil-drop-cache.org/pay"],
    { localIntelDomains: intel }
  );
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].riskCategory, "critical");
});

test("inspectLoginFormMetadata detects cross-host password posts while refusing password values", () => {
  const res = inspectLoginFormMetadata("https://mybank.example.com/login", {
    hasPasswordField: true,
    action: "http://collect-creds.xyz/steal",
  });
  assert.equal(res.suspicious, true);
  assert.ok(res.reasons.length >= 2);

  assert.throws(() =>
    inspectLoginFormMetadata("https://example.com", {
      hasPasswordField: true,
      passwordValue: "secret123",
    })
  );
});

test("manifests place webNavigation/scripting strictly under optional_permissions", () => {
  for (const fname of ["manifest.json", "manifest.firefox.json"]) {
    const manifest = JSON.parse(fs.readFileSync(path.join(EXT_ROOT, fname), "utf8"));
    assert.deepEqual(manifest.permissions, ["activeTab", "contextMenus", "storage"]);
    assert.ok(manifest.optional_permissions.includes("webNavigation"));
    assert.ok(manifest.optional_permissions.includes("scripting"));
    assert.equal(manifest.host_permissions, undefined);
  }
});
