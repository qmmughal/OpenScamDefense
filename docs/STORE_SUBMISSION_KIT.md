# Browser Extension Store Submission Kit (`v1.0.0`)

All release archives and store visuals are freshly built and verified against `manifest.json` / `manifest.firefox.json` (`version: "1.0.0"`, `7/7` automated tests passing).

## Verified Packages & Assets (Local `release/extensions/`)
- **Chrome & Microsoft Edge ZIP:** `release/extensions/openscamdefense-chrome-edge-v1.0.0.zip` (`33,036 bytes`, 12 files, MV3)
- **Mozilla Firefox (AMO) ZIP:** `release/extensions/openscamdefense-firefox-v1.0.0.zip` (`33,087 bytes`, 12 files, MV3 + `gecko.id: openscamdefense@openscamdefense.org`)
- **Store Screenshot (1280×800):** `release/extensions/store-screenshot-1280x800.png`
- **Small Promo Tile (440×280, Chrome Web Store):** `release/extensions/store-promo-440x280.png`
- **Extension Icons:** `browser-extension/icons/icon16.png`, `icon48.png`, `icon128.png`

---

## Listing Metadata (Copy-Paste Ready)

- **Name:** `OpenScamDefense`
- **Short Name:** `ScamDefense`
- **Version:** `1.0.0`
- **Category:** `Productivity` / `Privacy & Security`
- **License:** `Apache-2.0`
- **Homepage / Support URL:** `https://github.com/qmmughal/OpenScamDefense`
- **Privacy Policy URL:** `https://github.com/qmmughal/OpenScamDefense/blob/main/PRIVACY.md`
- **Summary (≤132 chars):**
  `Privacy-preserving, on-demand and opt-in real-time phishing protection. Zero browsing history or password collection.`

### Full Store Description
```text
OpenScamDefense is an open-source (Apache-2.0), privacy-first browser extension that helps you inspect suspicious links, messages, and login pages directly in your browser.

KEY FEATURES
• On-demand analysis of the current tab URL or selected text (right-click context menu).
• Offline rule checks for typosquatting, punycode (xn--), Unicode homographs, suspicious TLDs, dangerous schemes, gift-card/OTP phishing, and prompt-injection cues.
• Opt-in real-time navigation warnings and cross-host login-form metadata checks (disabled by default until you explicitly enable them).
• Explainable warnings: every indicator clearly explains why something looks suspicious—and never claims a LOW risk score is a guarantee of safety.
• User-controlled site exceptions stored locally in your browser.
• Optional connection to your own self-hosted OpenScamDefense API server (disabled by default).

STRICT PRIVACY COMMITMENTS
• Zero browsing history collection.
• Zero telemetry, analytics, or advertising.
• Never reads, stores, or transmits password field values.
• All default analysis runs locally offline in your browser.

Source code & documentation: https://github.com/qmmughal/OpenScamDefense
Live zero-upload demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
```

---

## Single-Purpose & Permission Justifications (Store Review Forms)

- **Single Purpose Statement:**
  `Analyze user-selected text, URLs, and (only when explicitly opted in) page navigation and login-form metadata locally to warn users about potential phishing and scam indicators.`
- **Are you using remote code?** `No` — all detection rules (`canonical_rules.js`, `local_analyzer.js`) are bundled locally inside the package.
- **`activeTab`:** Reads the active tab's URL only when the user clicks the extension popup or invokes a context menu check.
- **`contextMenus`:** Adds "Check selected text / link with OpenScamDefense" on-demand context menu actions.
- **`storage`:** Stores user preferences (protection level, opt-in state, site exception list, optional local API URL) strictly on-device.
- **Optional `webNavigation`:** Requested **only** when the user manually turns on opt-in real-time navigation warnings; never collects or uploads browsing history.
- **Optional `scripting` & `http://*/*`, `https://*/*`:** Requested **only** when the user enables opt-in suspicious link/login-form warnings; inspects form `action` metadata only and never reads password field values.
- **Data Usage Certification:** Does **not** collect or sell personally identifiable information, health, financial, authentication, communications, location, or web history data.

---

## Console Submission Steps

### 1. Chrome Web Store
1. Open https://chrome.google.com/webstore/devconsole (one-time \$5 developer registration if not already registered).
2. Click **New Item** → upload `release/extensions/openscamdefense-chrome-edge-v1.0.0.zip`.
3. Fill **Store Listing** using the copy above, upload `store-screenshot-1280x800.png` and `store-promo-440x280.png`, and set category **Privacy & Security**.
4. Complete **Privacy Practices** using the permission justifications and privacy URL above.
5. Submit for review.

### 2. Microsoft Edge Add-ons
1. Open https://partner.microsoft.com/dashboard/microsoftedge/overview (free developer account).
2. Click **Create new extension** → upload `release/extensions/openscamdefense-chrome-edge-v1.0.0.zip`.
3. Enter the same listing metadata, privacy URL, `store-screenshot-1280x800.png`, and `store-promo-440x280.png`.
4. Add reviewer notes confirming all default checks run offline with zero remote code and `webNavigation`/`scripting` are strictly opt-in.
5. Submit for certification.

### 3. Mozilla Firefox Add-ons (AMO)
1. Open https://addons.mozilla.org/developers/addon/submit/distribution (free account).
2. Choose **On this site** → upload `release/extensions/openscamdefense-firefox-v1.0.0.zip`.
3. Answer **No** to minified/obfuscated source (all JS files are plain readable ES modules).
4. Add listing copy, Apache-2.0 license, privacy policy URL, and `store-screenshot-1280x800.png`.
5. Submit for AMO review.
