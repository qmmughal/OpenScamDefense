import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeMobileConversation,
  analyzeMobileQrPayload,
  analyzeMobileText,
  analyzeMobileUrl,
} from "../src/engine.js";
import { MobileEncryptedHistoryStore } from "../src/encrypted_history.js";
import { handleSharedPayload } from "../src/share_target.js";

test("mobile offline engine analyzes text, URLs, QR payloads, and conversations with local intel", () => {
  const phishing = analyzeMobileUrl("https://paypa1-verify.xyz/login", ["bad-node.xyz"]);
  assert.ok(["high", "critical"].includes(phishing.riskCategory));

  const intelHit = analyzeMobileQrPayload("https://login.bad-node.xyz/claim", ["bad-node.xyz"]);
  assert.equal(intelHit.riskCategory, "critical");

  const conv = analyzeMobileConversation([
    "Keep this private from your family.",
    "Buy an Apple gift card urgently to pay clearance fee.",
  ]);
  assert.ok(["high", "critical"].includes(conv.riskCategory));

  const benign = analyzeMobileText("Meeting moved to 3 PM in conference room B.");
  assert.equal(benign.riskCategory, "low");
});

test("mobile share handler requires explicit user share and blocks covert collection", () => {
  assert.throws(() =>
    handleSharedPayload({ source: "sms_inbox_dump", explicitUserShare: true, text: "hi" })
  );
  assert.throws(() =>
    handleSharedPayload({ source: "user_share", explicitUserShare: false, text: "hi" })
  );
  const ok = handleSharedPayload({
    source: "android_share_sheet",
    explicitUserShare: true,
    kind: "url",
    url: "https://www.paypal.com/signin",
  });
  assert.equal(ok.result.riskCategory, "low");
});

test("mobile WebCrypto AES-GCM encrypted history supports save, wrong-key rejection, delete, and wipe", async () => {
  const store = new MobileEncryptedHistoryStore();
  await store.save("rec_1", { riskCategory: "high", score: 78 }, "correct-passphrase-123");
  const loaded = await store.load("rec_1", "correct-passphrase-123");
  assert.equal(loaded.score, 78);

  await assert.rejects(() => store.load("rec_1", "wrong-passphrase"));
  assert.equal(store.deleteById("rec_1"), true);
  assert.equal(store.count(), 0);

  await store.save("rec_2", { score: 10 }, "correct-passphrase-123");
  assert.equal(store.wipeAll(), 1);
  assert.equal(store.count(), 0);
});
