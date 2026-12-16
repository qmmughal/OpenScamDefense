# OpenScamDefense REST API Examples (`cURL`)

Start the API locally:

```bash
openscamdefense serve --host 127.0.0.1 --port 8000
```

## Health Check

```bash
curl http://127.0.0.1:8000/health
```

## Analyze Suspicious Text

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyze/text \
  -H "Content-Type: application/json" \
  -d '{"text": "URGENT: Your bank account has been suspended. Buy an Apple gift card to unlock it.", "save_to_history": false}'
```

## Analyze Suspicious URL (Offline)

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "https://paypa1-verify-login.xyz/signin", "save_to_history": false}'
```

## List, Export & Delete Opt-In History

```bash
curl http://127.0.0.1:8000/api/v1/history
curl -X DELETE http://127.0.0.1:8000/api/v1/history
```
