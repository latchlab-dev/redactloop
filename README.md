# RedactLoop v1.2.0

![RedactLoop Pro Banner](./web/og-preview.jpg)

**100% local reversible secret & PII redactor for ChatGPT, Claude, and Gemini workflows.**

Live Free Web App: **https://latchlab-dev.github.io/redactloop/**

---

## Why RedactLoop?

Developers and analysts paste `.env` files, production stack traces, SQL dumps, curl headers, and customer logs into AI assistants every day. Manually redacting secrets is slow, error-prone, and forces you to re-insert every value manually when the AI gives you fixed code back.

**RedactLoop closes the loop in 2 steps — completely inside your browser:**

1. **Mask**: Detects API keys (`sk-`, `sk-ant-`, `AIza`, `AKIA`, `ghp_`, `sk_live_`, `whsec_`, `xox*-`), PEM blocks, JWTs, DB URIs, `.env` values, emails, Luhn-verified credit cards, IPs, Korean PII (phone / RRN), and custom regex patterns — replacing them with deterministic tokens like `{{OPENAI_KEY_1}}` and `{{DB_URI_1}}`.
2. **Audit & Guard**: Runs a second-layer literal-prefix audit (`scanResidualLeaks()`) over the final masked output before you copy it, blocking accidental paste of surviving prefixes.
3. **Rotate-If-Sent Workflow**: Already pasted a real secret into a prompt? Generate a **1-click secret-free Rotation Incident Ticket** (Markdown checklist + official provider revoke links) — because once a key leaves your machine, recovery is rotation, not redaction.
4. **Unmask & Auto-Wipe**: Paste the AI's reply back and restore every real value in **1 click**. The in-memory vault auto-wipes after 15 minutes of inactivity, and optional disk exports are encrypted with **PBKDF2-SHA256 + AES-256-GCM** by default.

- **Zero servers, zero API calls, zero telemetry** — inspect the source code in this repo or open your browser's Network tab to verify.
- **Deterministic placeholders** — repeated occurrences of the same secret receive the exact same token, preserving code and log relationships for LLMs.
- **Bilingual UI** — instant English / 한국어 toggle.

---

## Free Open Core vs. Pro Pack

| Feature | Free Web App (This Repo) | RedactLoop Pro Pack (`$5` Launch / PWYW) |
| --- | :---: | :---: |
| Client-side reversible Mask & Unmask | Yes | Yes |
| 11 detector categories + custom regex + allowlist | Yes | Yes |
| Second-layer residual prefix audit + pre-copy leak guard | Yes | Yes |
| 1-click secret-free Rotation Incident Ticket (EN/KO) | Yes | Yes |
| 15-minute auto-wipe vault + AES-256-GCM encrypted JSON export | Yes | Yes |
| Zero-dependency Node CLI (`mask`, `unmask`, `rotate`, CI `check`, `--passphrase-env` encrypted vaults) | — | Yes |
| Chrome Extension (Manifest V3, residual-leak copy blocking, zero host-spying permissions) | — | Yes |
| Single-file air-gapped offline HTML (`redactloop-offline.html`) | — | Yes |

**[Get RedactLoop Pro Pack on Gumroad (Pay What You Want — `$1+`, suggested `$5`)](https://latchlab.gumroad.com/l/redactloop-pro)**

---

## Run Tests Locally

Zero `npm install` required (uses Node.js built-in test runner):

```bash
node --test tests/redactor.test.mjs
```

## License

MIT License — LatchLab
