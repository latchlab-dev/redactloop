# RedactLoop v1.3.0

![RedactLoop Pro Banner](./web/og-preview.jpg)

**100% local reversible secret & PII redactor for ChatGPT, Claude, and Gemini workflows.**

Live Free Web App: **https://latchlab-dev.github.io/redactloop/**

---

## Why RedactLoop?

Developers and analysts paste `.env` files, production stack traces, YAML/JSON configs, SQL dumps, curl headers, and customer logs into AI assistants every day. Manually redacting secrets is slow, error-prone, and forces you to re-insert every value manually when the AI gives you fixed code back.

**RedactLoop closes the loop in 2 steps — completely inside your browser (enforced by `Content-Security-Policy: connect-src 'none'`):**

1. **Mask**: Detects PEM/PGP/PuTTY/age private keys, AI keys (OpenAI, Anthropic, Gemini, OpenRouter, Hugging Face, Groq, xAI, Replicate, Perplexity), Cloud/VCS/SaaS keys (AWS, GitHub, GitLab, Stripe, Toss Payments, Slack, Discord webhooks, npm, PyPI, Docker, Google OAuth, Supabase, SendGrid, Notion, Linear, Telegram, Azure), JWTs, HTTP auth/cookies/URL query/CLI credentials, DB/auth URIs (including empty-user `redis://:pw@` and optional host/port-preserving mode), `.env`/YAML/JSON/JS assignments, emails, Luhn-verified credit cards, IPs, Korean PII (`+82 10-...` / hyphenated & hyphenless RRN), and ReDoS-checked custom regex rules.
2. **Audit & Pre-Copy Guard**: Runs a second-layer non-overlapping literal-prefix audit (`scanResidualLeaks()`) before copying (guarding both the Copy button and `Ctrl+C`), with 1-click detector re-enable & re-mask.
3. **Rotate-If-Sent Workflow**: Already pasted a real secret into a prompt? Generate a **1-click secret-free Rotation Incident Ticket** (EN/KO Markdown checklist + official provider revoke links + card/PII guidance) — because once a key leaves your machine, recovery is rotation, not redaction.
4. **Unmask with Prompt-Injection Guard (Best-Effort Heuristic)**: Paste the AI's reply back and restore values cleanly (with tolerant placeholder recovery) while flagging tokens placed in/next to AI-generated external URLs, `curl`/`wget`/`fetch`/`nslookup` commands, or unexpected token count increases. Always inspect restored code before running it.
5. **Hardened Vault Lifecycle**: Persistent multi-turn in-memory session vault with explicit **New Session** reset, 15-minute inactivity auto-clear + `pagehide` form wipe, and **PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM + AAD** encrypted JSON export (Unicode NFC normalized for cross-platform Korean passphrases).

- **Zero servers, zero API calls, zero telemetry** — enforced by strict CSP (`connect-src 'none'`) and inspectable in this open-source repo.
- **Deterministic placeholders** — repeated occurrences share the same token across turns (with optional session nonce tokens like `{{OPENAI_KEY_1_7f3a}}`).
- **Bilingual UI** — instant English / 한국어 toggle.

---

## Free Open Core vs. Pro Pack

| Feature | Free Web App (This Repo) | RedactLoop Pro Pack (`$5` Launch / PWYW) |
| --- | :---: | :---: |
| Client-side reversible Mask & Unmask + Prompt-Injection Guard | Yes | Yes |
| 11 detector categories (40+ rules) + ReDoS-guarded custom regex + 1-click allowlist | Yes | Yes |
| Second-layer residual prefix audit + Pre-Copy Guard (button & `Ctrl+C`) | Yes | Yes |
| 1-click secret-free Rotation Incident Ticket (EN/KO) | Yes | Yes |
| 15-min auto-clear vault + PBKDF2-600k / AES-256-GCM + AAD encrypted export | Yes | Yes |
| Zero-dependency Node 20+ CLI (`mask`, `unmask --strict`, `rotate`, recursive CI `check --staged --sarif`, encrypted-by-default vaults) | — | Yes |
| Chrome Extension (MV3 toolbar popup, zero host permissions, Mask/Unmask/Rotate + exfiltration guard) | — | Yes |
| Single-file air-gapped offline HTML (`redactloop-offline.html` with hash-locked CSP & `SHA256SUMS.txt`) | — | Yes |

**[Get RedactLoop Pro Pack on Gumroad (Pay What You Want — `$1+`, suggested `$5`)](https://latchlab.gumroad.com/l/redactloop-pro)**

---

## Run Tests Locally

Zero `npm install` required (Node.js 20+ built-in test runner):

```bash
node --test tests/redactor.test.mjs
```

> Note: Opening `web/index.html` directly via `file://` is blocked by browser ES module CORS rules; serve it over a local HTTP server (e.g. `npx serve .`) or use the single-file `redactloop-offline.html` build from the Pro Pack.

## License

MIT License — LatchLab
