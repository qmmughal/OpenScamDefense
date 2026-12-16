# OpenScamDefense Mobile Companion (PWA & Capacitor Scaffold)

The web interface (`web/`) includes a privacy-preserving Progressive Web App manifest (`web/public/manifest.webmanifest`) and service worker (`web/public/sw.js`) that caches only the static UI shell—never `/api/` analysis payloads.

## Packaging for Android / iOS with Capacitor

```bash
cd web && npm run build
npx cap add android
npx cap add ios
npx cap sync
```

Configure the mobile build to point `VITE_API_BASE_URL` at your self-hosted OpenScamDefense backend over HTTPS.
