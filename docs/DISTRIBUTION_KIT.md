# Distribution & Directory Submission Kit (`v1.0.0`)

Ready-to-submit metadata for YouTube, MCP directories, Awesome GitHub lists, and Hacker News.

---

## 1. YouTube Upload Kit

- **Video File:** `docs/assets/openscamdefense-demo-60s.mp4` (`1280×720`, `30 fps`, `60.0s`, `1.48 MB`)
- **Thumbnail:** `docs/assets/youtube-thumbnail.png` (`1280×720`)
- **Captions (CC):** `docs/assets/openscamdefense-demo-60s.srt` (upload under Subtitles → Upload file → With timing)
- **Title:**
  `OpenScamDefense v1.0.0 — Local-First, Offline Scam & Phishing Defense (60s Demo)`
- **Category:** `Science & Technology`
- **Tags:**
  `openscamdefense, cybersecurity, anti-phishing, scam detector, open source, privacy, mcp server, ai safety, offline security, dotnet, python, typescript`
- **Description (with chapters):**
```text
OpenScamDefense v1.0.0 is an Apache-2.0, local-first, privacy-preserving scam and phishing defense platform — zero cloud uploads, zero telemetry, and no mandatory paid AI APIs.

Try the zero-upload live browser demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
GitHub repository & 10 starter issues: https://github.com/qmmughal/OpenScamDefense
Researcher call & Discussions: https://github.com/qmmughal/OpenScamDefense/discussions/11

Install v1.0.0:
• Python CLI & REST API: pip install openscamdefense
• Python SDK: pip install openscamdefense-sdk
• .NET 10 SDK: dotnet add package OpenScamDefense.Sdk
• TypeScript SDK: npm install @qmmughal/openscamdefense-sdk

Chapters:
0:00 Intro — OpenScamDefense v1.0.0 (Apache 2.0)
0:05 Fake Bank SMS (CRITICAL 84/100, zero uploads)
0:13 Offline lookalike URL analysis
0:19 Legitimate 2FA notice (LOW ≠ guaranteed safe)
0:25 Multi-turn conversation grooming timeline
0:32 13 country packs & 20 language/script tags
0:38 Dark Mode & 8-scenario Recovery Assistant
0:44 OpenScamGuard 10-tool MCP agent guard
0:50 Offline CLI URL inspection
0:55 Install links & contributing

Honest caveats: Numeric risk scores (0–100) are uncalibrated heuristic indices, LOW risk is never a guarantee of safety, and current OpenScamBench v1–v4 suites use labeled synthetic and sanitized hard-negative fixtures.
```

---

## 2. MCP Directory Submissions (`OpenScamGuard`)

`OpenScamGuard` is a standard JSON-RPC 2.0 stdio MCP server exposing **10 defensive tools**:
`check_url`, `check_message`, `check_email`, `check_document`, `check_conversation`, `check_prompt_injection`, `check_payment_request`, `check_tool_action`, `verify_domain`, `explain_risk`.

### Standard `mcp.json` Configuration Snippet
```json
{
  "mcpServers": {
    "openscamguard": {
      "command": "openscamdefense",
      "args": ["mcp-serve"]
    }
  }
}
```
*(Install prerequisite: `pip install openscamdefense`)*

### Short Description
`Local-first, Apache-2.0 defensive MCP server (10 tools) that inspects URLs, messages, emails, documents, conversations, prompt injections, and payment requests offline—blocking secret leaks and enforcing human approval even on low risk scores.`

### Verified Directories to Submit To
1. **mcpservers.org** *(also feeds `wong2/awesome-mcp-servers`, which no longer accepts PRs)* — https://mcpservers.org/submit
2. **Glama MCP Directory** *(prerequisite before opening a PR on `punkpeye/awesome-mcp-servers`, which verifies a Glama backlink)* — https://glama.ai/mcp/servers
3. **MCP.so** — https://mcp.so (click **Submit**)
4. **Official MCP Registry** — https://modelcontextprotocol.io/registry/about

---

## 3. Awesome GitHub Lists (Compliant Entries Ready)

> Want me to fork and open pull requests to any of these repos using your `gh` account? Reply with which list(s) you'd like me to submit to.

- **`ottosulin/awesome-ai-security`** *(1.6k+ stars, active)*
  `- [OpenScamDefense](https://github.com/qmmughal/OpenScamDefense) - Local-first, Apache-2.0 scam, phishing, and prompt-injection detection platform with a 10-tool MCP agent guard (OpenScamGuard).`
- **`scadastrangelove/awesome-ai-security-tools`** *(1.8k+ stars, active)*
  `- [OpenScamDefense](https://github.com/qmmughal/OpenScamDefense) - Offline scam, phishing URL, document, and multi-turn conversation analyzer with STIX/TAXII/MISP support and MCP security gateway. (Apache-2.0)`
- **`PhishyAlice/awesome-phishing`** *(173 stars, active)*
  `- [OpenScamDefense](https://github.com/qmmughal/OpenScamDefense) - Local-first, offline phishing URL/homograph, email, QR, OCR, and smishing triage engine with explainable warnings and browser extensions. (Apache-2.0)`
- **`sbilly/awesome-security`** *(Anti-Spam / Threat Intelligence section)*
  `* [OpenScamDefense](https://github.com/qmmughal/OpenScamDefense) - Local-first, explainable scam and phishing defense platform with offline URL/email/QR/doc analysis, STIX 2.1/TAXII 2.1/MISP intel, and MCP agent guard. (Apache-2.0)`

---

## 4. Hacker News (`Show HN`)

- **Submit page:** https://news.ycombinator.com/submit
- **Title & body:** Ready to copy-paste in [LAUNCH_POSTS.md](LAUNCH_POSTS.md#3-hacker-news-show-hn)
