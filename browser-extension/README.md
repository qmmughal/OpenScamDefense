# OpenScamDefense Browser Extension (Chrome, Edge & Firefox)

Privacy-preserving on-demand scam & phishing check extension.

## Permissions & Privacy

- Only requests `activeTab`, `contextMenus`, and `storage`.
- Does **not** request `history`, `tabs` (global), or `<all_urls>`.
- Browsing history is never recorded or transmitted.
- Works 100% locally in **Local-Only** mode, or optionally queries your local `127.0.0.1:8000` OpenScamDefense API.

## Loading Locally

- **Chrome / Edge:** Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, and click **Load unpacked** selecting `browser-extension/`.
- **Firefox:** Copy `manifest.firefox.json` to `manifest.json` (or load via `about:debugging` -> **Load Temporary Add-on**).

## Tests

```bash
node --test browser-extension/test/analyzer.test.mjs
```
