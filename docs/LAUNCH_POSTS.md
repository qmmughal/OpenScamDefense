# OpenScamDefense — High-Signal Launch & Community Posts (`v1.0.2+`)

> **Posting rules that actually earn GitHub stars:**
> 1. **Lead with a real story or an honest engineering finding**, never a feature dump.
> 2. **On LinkedIn, attach a native 30–60s video (`docs/assets/openscamdefense-demo-60s.mp4`) and put the GitHub + Demo links in the first comment** (external links inside the main LinkedIn body reduce reach).
> 3. **Keep every caveat upfront** — security engineers star repos that publish honest real-world recall/FPR numbers and ignore repos claiming "100% accuracy."

---

## 1. LinkedIn — Main Launch Post (Honest Benchmark Story)

*(Attach `docs/assets/openscamdefense-demo-60s.mp4` natively. Put the links in the **first comment** immediately after posting.)*

I tested my open-source, 100% offline scam detector against **4,229 live URLs** (OpenPhish, PhishTank, Tranco Top 2,000) and **5,574 real SMS messages**.

Here is the honest truth about what worked—and what broke.

When I started building **OpenScamDefense** (Apache-2.0), I was tired of consumer scam checkers asking ordinary people and elderly parents to upload private bank texts and screenshots to closed cloud AIs—only to get a black-box score with zero explanation.

So I built an offline-first engine that inspects messages, lookalike URLs, emails, QR codes, and screenshots right on your device without ever opening a suspicious link.

Then I stopped trusting synthetic tests and ran it against real public feeds with **zero threat-intel feeds loaded**:

1. **The first run humbled me.**
   On Tranco Top 2,000 legitimate websites, my early rules had a 2.75% false-positive rate—flagging `amazon.co.uk`, `dns.google`, `usgs.gov`, and long English domains like `enable-javascript.com`. Fixing closed ICANN brand TLDs, `.gov` typosquat guards, and naive Shannon entropy cut benign false positives down to **0.30%** (excluding intentional URL-shortener warnings), with **98.83% precision** at **~1.1 ms/URL**.

2. **Offline URL rules hit a ~38% recall ceiling—and here is why.**
   On active OpenPhish and PhishTank feeds, roughly a quarter to a third of missed phishing URLs live on legitimate shared PaaS platforms (`pages.dev`, `vercel.app`, `weebly.com`, `blogspot.com`) with zero brand typosquatting in the hostname. Pure offline URL rules simply cannot catch those alone—which is why we pair URL checks with message/screenshot context and opt-in local threat-intel feeds (`OpenScamIntel`).

3. **Zero false alarms on 4,827 real everyday texts.**
   Across the UCI SMS Spam Collection (5,574 messages), deterministic rules produced **0 / 4,827 false positives (`0.00%` FPR)** and caught **50% of prize/cash-award scams** in `0.69 ms/msg`.

It also ships with a **10-tool MCP server (`OpenScamGuard`)** so AI agents can check links, block seed-phrase leaks, and require human approval before risky actions—plus 13 regional country packs (including Urdu, Roman Urdu, Hindi, Arabic, and Swahili).

If you want to break it, submit a real-world false positive, or train a better open-license ONNX model to beat our baseline, links to the zero-upload browser demo and GitHub repo are in the first comment. 👇

#OpenSource #CyberSecurity #AntiPhishing #PrivacyByDesign #AISafety #MCP #Python

### First Comment (post immediately)
> Try it in your browser (zero uploads, runs locally): https://huggingface.co/spaces/qmmughal/OpenScamDefense
>
> GitHub repo + full reproducible benchmark reports (`pip install openscamdefense`): https://github.com/qmmughal/OpenScamDefense
>
> If this could protect a parent or teammate, a ⭐ on GitHub helps others find it!

---

## 2. LinkedIn — Pakistan / South Asia Follow-Up Post (1 Week Later)

*(Record a 30-second screen clip pasting a realistic Roman Urdu bank / Easypaisa / JazzCash / Benazir Income Support scam into the browser demo, then post with the links in the first comment.)*

Almost every family WhatsApp group in Pakistan has seen a message like this:

> *"Apka Easypaisa account block ho raha hai, abhi OTP share karein warna balance freeze ho jayega."*

Most global anti-phishing tools barely understand **Urdu** or **Roman Urdu**—and asking our parents to upload private banking screenshots to a paid cloud chatbot isn't realistic.

That's why I added dedicated **Urdu, Roman Urdu, Hindi, Hinglish, and Pakistan (`PK`) / India (`IN`) country packs** to **OpenScamDefense**—a free, Apache-2.0, 100% offline scam checker.

- Works in the browser with **zero uploads** (your messages never leave your phone or laptop)
- Explains *why* a message looks suspicious in plain language (with Large Text, High Contrast, and **RTL** support)
- Includes a **Guided Recovery Assistant** ("I already shared my OTP / sent money—what do I do right now?")
- Open-source on GitHub (`pip install openscamdefense`)

If you're a developer or security researcher in Pakistan or South Asia, I'd love your help expanding the `PK`, `IN`, `SA`, and `AE` regional scam patterns (especially real anonymized smishing phrases our rules still miss).

Live zero-upload demo & GitHub link in the first comment. 👇

#PakistanTech #CyberSecurity #OpenSource #UrduTech #Privacy #AntiPhishing

---

## 3. Hacker News (`Show HN`)

*(Post Tuesday–Thursday, 8:00–10:30 AM US Eastern. Reply quickly and technically to every comment.)*

**Title:**
`Show HN: OpenScamDefense – Offline scam detector + 10-tool MCP guard, benchmarked on 4.2k live URLs`

**Body:**
Hi HN,

I built OpenScamDefense (Apache-2.0): a local-first, offline scam and phishing triage engine for text messages, URLs, `.eml` files, QR codes, and screenshots—plus a 10-tool MCP server (`OpenScamGuard`) to guard AI agents against phishing links, prompt injection, and secret/seed-phrase leaks.

- Repo: https://github.com/qmmughal/OpenScamDefense
- Zero-upload browser demo (runs client-side JS): https://huggingface.co/spaces/qmmughal/OpenScamDefense
- Install CLI: `pip install openscamdefense`

Why build it? Consumer scam checkers (Scamio, Norton Genie) require uploading private texts/screenshots to closed cloud models and give black-box prose. OpenScamDefense runs strictly offline (URL analysis never opens sockets or resolves DNS), returns exact indicator IDs + evidence snippets, and labels its 0–100 score explicitly as an uncalibrated heuristic index.

Instead of only quoting synthetic fixtures, we added reproducible offline benchmarks against live public feeds (`benchmarks/real_world_url_eval.py` and `benchmarks/real_world_text_eval.py`):

- **4,229 live URLs (Tranco Top 2,000 + OpenPhish + PhishTank, zero threat feeds loaded):**
  - Tranco Top 2,000 benign FPR: **0.50%** (**0.30%** excluding intentional URL-shortener warnings), **0.10%** at `HIGH+`, 0.87 ms mean latency.
  - OpenPhish recall: **36.44%** (`MODERATE+`), PhishTank recall: **37.90%** (`MODERATE+`), combined precision **98.83%**, PR-AUC **0.6367**.
  - Why ~60% of live phishing URLs are missed by lexical rules alone: 22–32% of misses are hosted on legitimate shared PaaS platforms (`pages.dev`, `vercel.app`, `weebly.com`, `blogspot.com`) with no brand typosquatting in the hostname—an honest structural ceiling of pure offline URL heuristics, which is why the engine pairs lexical checks with message context and opt-in local threat feeds (`OpenScamIntel`).
- **5,574 real SMS messages (UCI SMS Spam Collection):**
  - **0 / 4,827 benign false positives (0.00% FPR)**, 50% recall on prize/cash-award scams, 11.65% overall recall (most UCI spam are 2012 UK shortcode/ringtone ads rather than financial scams).

Every remaining Tranco false positive (`behance.net`, `ficbook.net`, etc.) is listed openly in `benchmarks/results/REAL_WORLD_URL_BENCHMARK.md`.

Would love brutal feedback on false positives/negatives, the offline PSL/homograph rules, and ideas for training a real open-license multilingual ONNX smishing classifier to beat the deterministic baseline.

---

## 4. Reddit Posts (Tailored per Subreddit)

### `r/privacy` & `r/selfhosted`
**Title:** `I built an Apache-2.0, 100% offline scam & phishing detector so you don't have to upload private texts/screenshots to cloud AIs`

**Angle:** Focus on zero telemetry, zero outbound DNS/HTTP during URL inspection, self-hostable FastAPI + React PWA (`openscamdefense serve`), opt-in local SQLite history, and the zero-upload browser demo. Mention the honest 0.30% benign FPR / ~38% lexical-only recall benchmark and link `https://github.com/qmmughal/OpenScamDefense`.

### `r/cybersecurity`
**Title:** `Benchmarked my open-source offline URL/SMS scam detector against 4,229 live OpenPhish/PhishTank/Tranco URLs & 5,574 SMS messages — lessons on PaaS phishing & false positives`

**Angle:** Lead with the engineering post-mortem: why naive Shannon entropy flagged `enable-javascript.com`, why `.gov` domains tripped `.com` typosquat checks (`usgs.gov` vs `usps.com`), how PaaS-hosted phishing (`pages.dev`, `vercel.app`, `weebly.com`) caps lexical-only recall at ~38%, and how `OpenScamIntel` (Ed25519-signed STIX/TAXII/MISP bundles) bridges the gap.

### `r/Python`
**Title:** `OpenScamDefense v1.0.2: Offline phishing URL, SMS, email & QR analyzer CLI + FastAPI + 10-tool MCP server (pip install openscamdefense)`

**Angle:** Lead with the 2-line CLI quickstart (`pip install openscamdefense`), sub-millisecond pure-Python offline PSL + homograph skeletonizer, zero-network unit test invariant (`patch(socket.socket)`), and reproducible `OpenPhish`/`PhishTank`/`Tranco` benchmark scripts.

---

## 5. X (Twitter) — 4-Post Thread

**Post 1/4** *(attach `docs/assets/demo.gif`)*
> I tested my 100% offline open-source scam detector against 4,229 live URLs (OpenPhish, PhishTank, Tranco Top 2k) and 5,574 real SMS messages.
>
> • 0.30% benign URL FPR (excl. shorteners), 98.8% precision, ~1 ms/URL
> • 0.00% FPR on 4,827 everyday texts
> • Honest ~38% URL recall ceiling (PaaS phishing!)
>
> Repo: https://github.com/qmmughal/OpenScamDefense

**Post 2/4**
> First run was humbling: my early rules flagged `amazon.co.uk`, `dns.google`, `usgs.gov`, and `enable-javascript.com`.
>
> Real-world benchmarking forced real fixes:
> • Closed ICANN brand gTLDs (`.google`, `.apple`, `.microsoft`)
> • `.gov`/`.mil` typosquat guards
> • Character-distribution entropy check (digits + vowel ratio)

**Post 3/4**
> Why do pure offline URL rules miss ~60% of live phishing?
>
> Roughly 25–32% of missed URLs live on legitimate PaaS hosts (`pages.dev`, `vercel.app`, `weebly.com`, `blogspot.com`) with zero brand typosquatting.
>
> That's why OpenScamDefense pairs lexical checks with message/screenshot context + opt-in local OpenScamIntel feeds.

**Post 4/4**
> Try it locally in 10 seconds (zero cloud uploads, never opens links):
>
> `pip install openscamdefense`
> `openscamdefense analyze-url "https://paypa1-security-verify.xyz/signin"`
>
> Zero-upload browser demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
> Also ships a 10-tool MCP server (`openscamdefense mcp-serve`) for AI agents.

---

## 6. Awesome Lists & MCP Directory Submission Entries (Copy-Paste Ready)

### `punkpeye/awesome-mcp-servers` (Security section)
```markdown
- [qmmughal/OpenScamDefense](https://github.com/qmmughal/OpenScamDefense) 🐍 🏠 - Offline, local-first scam & phishing defense engine with `OpenScamGuard`, a 10-tool JSON-RPC 2.0 MCP server (`check_url`, `check_message`, `check_email`, `check_prompt_injection`, `check_payment_request`, `check_tool_action`, etc.) that blocks secret/seed-phrase leaks and enforces human approval for risky agent actions.
```

### `awesome-privacy` / `awesome-selfhosted`
```markdown
- [OpenScamDefense](https://github.com/qmmughal/OpenScamDefense) - Local-first, explainable scam and phishing detector for SMS, URLs, `.eml` emails, QR codes, and screenshots with zero cloud uploads, zero telemetry, and reproducible offline benchmarks. (`Apache-2.0`, `Python`)
```

### Smithery / Glama MCP Directory Listing
- **Name:** `OpenScamGuard (OpenScamDefense)`
- **Category:** Security / AI Safety
- **Repository:** `https://github.com/qmmughal/OpenScamDefense`
- **Install:** `pip install openscamdefense`
- **Command:** `openscamdefense mcp-serve`
- **Tagline:** 10-tool offline MCP guard for AI agents: inspects URLs, messages, emails, prompt injections, payment requests, and tool actions locally with zero cloud uploads.
