# OpenScamDefense Mobile (`mobile/`)

Cross-platform Capacitor application core supporting **explicit user-initiated** phishing, URL, QR, conversation, and self-hosted backend checks without covert SMS, call log, or contacts access.

## Included Modules
- `src/engine.js` — Offline canonical-rule scam/URL/QR/conversation engine + local threat-intel lookup + optional self-hosted backend client.
- `src/encrypted_history.js` — WebCrypto PBKDF2 + AES-GCM encrypted local history store with per-item deletion and full wipe.
- `src/share_target.js` — Explicit OS share payload normalizer enforcing `explicitUserShare: true`.
- `android/share_intent_template.xml` & `ios/ShareExtensionTemplate.swift` — OS share target templates requiring **no** `READ_SMS`, `READ_CALL_LOG`, or `READ_CONTACTS`.

## Build Prerequisites & Host Blockers
Native `.apk`/`.aab` and `.ipa` binaries require platform SDKs that are not preinstalled in this environment:
- **Android**: JDK 17+ (`java`), Android SDK/Build-Tools (`adb`, Gradle), and `npx cap add android`.
- **iOS**: macOS with Xcode & CocoaPods and Apple signing certificates.
