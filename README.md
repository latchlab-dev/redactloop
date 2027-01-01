# RedactLoop

![RedactLoop Pro Banner](./web/og-preview.jpg)

**100% local reversible secret & PII redactor for ChatGPT, Claude, and Gemini workflows.**

Live Free Web App: **https://latchlab-dev.github.io/redactloop/**

---

## Why RedactLoop?

Developers and analysts paste `.env` files, production stack traces, SQL dumps, curl headers, and customer logs into AI assistants every day. Manually redacting secrets is slow, error-prone, and forces you to re-insert every value manually when the AI gives you fixed code back.

**RedactLoop closes the loop in 2 steps — completely inside your browser:**

1. **Mask**: Detects API keys, PEM blocks, JWTs, DB URIs, `.env` values, emails, Luhn-verified credit cards, IPs, Korean PII (phone / RRN), and custom regex patterns — replacing them with deterministic tokens like `{{OPENAI_KEY_1}}` and `{{DB_URI_1}}`.
2. **Unmask**: Paste the AI's reply back and restore every real value in **1 click**.

- **Zero servers, zero API calls, zero telemetry** — inspect the source code in this repo or open your browser's Network tab to verify.
- **Deterministic placeholders** — repeated occurrences of the same secret receive the exact same token, preserving code and log relationships for LLMs.
- **Bilingual UI** — instant English / 한국어 toggle.

---

## Free Open Core vs. Pro Pack

| Feature | Free Web App (This Repo) | RedactLoop Pro Pack (`$5` Launch / PWYW) |
| --- | :---: | :---: |
| Client-side reversible Mask & Unmask | Yes | Yes |
| 11 detector categories + custom regex + allowlist | Yes | Yes |
| Local JSON session vault import/export | Yes | Yes |
| Zero-dependency Node CLI (`mask`, `unmask`, CI `check`) | — | Yes |
| Chrome Extension (Manifest V3, zero host-spying permissions) | — | Yes |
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
