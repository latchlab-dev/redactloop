import test from "node:test";
import assert from "node:assert/strict";
import {
  REDACTLOOP_VERSION,
  maskText,
  unmaskText,
  isValidLuhn,
  validateCustomRule,
  scanResidualLeaks,
  buildRotationTicket,
  encryptVault,
  decryptVault,
  isEncryptedVault,
} from "../core/redactor.js";

test("exports v1.2.0 version constant", () => {
  assert.equal(REDACTLOOP_VERSION, "1.2.0");
});

test("masks major cloud, AI, DB, JWT, and email secrets deterministically and restores cleanly", () => {
  const sample = [
    'OPENAI_API_KEY="sk-proj-1234567890abcdef1234567890abcdef"',
    "ANTHROPIC_KEY=sk-ant-api03-abcdef1234567890abcdef1234567890",
    "GOOGLE_KEY=AIzaSyD1234567890abcdef1234567890abcdef12",
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    "STRIPE_WEBHOOK_SECRET=whsec_1234567890abcdef1234567890",
    "DATABASE_URL=postgresql://admin:SuperSecret99!@db.prod.internal:5432/app",
    "CONTACT=founder@example.com",
    "REPEAT_CONTACT=founder@example.com",
    "AUTH=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "SERVER_IP=203.0.113.42",
    "LOCAL_IP=127.0.0.1",
  ].join("\n");

  const masked = maskText(sample);

  assert.ok(masked.maskedText.includes("{{OPENAI_KEY_1}}"));
  assert.ok(masked.maskedText.includes("{{ANTHROPIC_KEY_1}}"));
  assert.ok(masked.maskedText.includes("{{GOOGLE_API_KEY_1}}"));
  assert.ok(masked.maskedText.includes("{{AWS_KEY_1}}"));
  assert.ok(masked.maskedText.includes("{{STRIPE_KEY_1}}"));
  assert.ok(masked.maskedText.includes("{{DB_URI_1}}"));
  assert.ok(masked.maskedText.includes("{{JWT_TOKEN_1}}"));
  assert.ok(masked.maskedText.includes("{{IP_ADDR_1}}"));
  assert.ok(masked.maskedText.includes("LOCAL_IP=127.0.0.1"));
  const emailOccurrences = masked.maskedText.match(/\{\{EMAIL_1\}\}/g) || [];
  assert.equal(emailOccurrences.length, 2);

  assert.ok(!masked.maskedText.includes("SuperSecret99!"));
  assert.ok(!masked.maskedText.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!masked.maskedText.includes("whsec_"));
  assert.ok(!masked.maskedText.includes("founder@example.com"));

  const aiReply = masked.maskedText + "\n# AI added retry timeout\nRETRY_MS=3000";
  const restored = unmaskText(aiReply, masked.vault);
  assert.equal(restored.restoredText, sample + "\n# AI added retry timeout\nRETRY_MS=3000");
  assert.equal(restored.unknownTokens.length, 0);
});

test("masks Korean PII (phone numbers and valid RRN) accurately", () => {
  const input = "고객 연락처: 010-9876-5432, 주민번호: 900101-1234567, 일반숫자: 123456-9999999";
  const masked = maskText(input);
  assert.ok(masked.maskedText.includes("{{KR_PHONE_1}}"));
  assert.ok(masked.maskedText.includes("{{KR_RRN_1}}"));
  assert.ok(masked.maskedText.includes("123456-9999999"));
  const restored = unmaskText(masked.maskedText, masked.vault);
  assert.equal(restored.restoredText, input);
});

test("validates credit cards via Luhn and avoids masking random 16-digit numbers", () => {
  assert.equal(isValidLuhn("4111-1111-1111-1111"), true);
  assert.equal(isValidLuhn("4111-1111-1111-1112"), false);

  const input = "Card: 4111-1111-1111-1111 vs Bad: 4111-1111-1111-1112";
  const masked = maskText(input);
  assert.ok(masked.maskedText.includes("{{CARD_NUM_1}}"));
  assert.ok(masked.maskedText.includes("4111-1111-1111-1112"));
});

test("supports custom rules, allowlist, and multi-turn shared vault", () => {
  const turn1 = maskText("Project: ACME-9912 and KeepMe: SAFE-0001", {
    customRules: [{ name: "PROJ_ID", pattern: "\\b(?:ACME|SAFE)-\\d{4}\\b" }],
    allowlist: ["SAFE-0001"],
  });
  assert.ok(turn1.maskedText.includes("{{PROJ_ID_1}}"));
  assert.ok(turn1.maskedText.includes("SAFE-0001"));

  const turn2 = maskText("Second mention of ACME-9912 and new ACME-8888", {
    customRules: [{ name: "PROJ_ID", pattern: "\\bACME-\\d{4}\\b" }],
    vault: turn1.vault,
  });
  assert.ok(turn2.maskedText.includes("{{PROJ_ID_1}}"));
  assert.ok(turn2.maskedText.includes("{{PROJ_ID_2}}"));

  const restored = unmaskText("Fixed {{PROJ_ID_1}} and {{PROJ_ID_2}} (missing {{UNKNOWN_9}})", turn2.vault);
  assert.equal(restored.restoredText, "Fixed ACME-9912 and ACME-8888 (missing {{UNKNOWN_9}})");
  assert.deepEqual(restored.unknownTokens, ["{{UNKNOWN_9}}"]);
});

test("masks multiline PEM private keys cleanly", () => {
  const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestline1\nMIIEpAIBAAKCAQEAtestline2\n-----END RSA PRIVATE KEY-----";
  const input = `key:\n${pem}\ndone`;
  const masked = maskText(input);
  assert.equal(masked.maskedText, "key:\n{{PRIVATE_KEY_1}}\ndone");
  assert.equal(unmaskText(masked.maskedText, masked.vault).restoredText, input);
});

test("validates custom regex safely", () => {
  assert.equal(validateCustomRule("[a-z]+").valid, true);
  assert.equal(validateCustomRule("[unclosed").valid, false);
});

test("scanResidualLeaks flags unmasked literal prefixes with provider metadata and passes clean output", () => {
  const sample = "Header uses sk-proj-1234567890abcdef1234567890abcdef and whsec_abcdef1234567890 and AWS=AKIAIOSFODNN7EXAMPLE";
  const partial = maskText(sample, { enabledCategories: { ai_key: false, cloud_key: false } });
  const leakAudit = scanResidualLeaks(partial.maskedText);
  assert.equal(leakAudit.clean, false);
  const openaiHit = leakAudit.hits.find((h) => h.id === "openai_key");
  const stripeHit = leakAudit.hits.find((h) => h.id === "stripe_key");
  assert.ok(openaiHit);
  assert.equal(openaiHit.provider, "OpenAI");
  assert.ok(openaiHit.revokeUrl.includes("platform.openai.com"));
  assert.ok(stripeHit);
  assert.equal(stripeHit.provider, "Stripe");

  const clean = maskText(sample);
  const cleanAudit = scanResidualLeaks(clean.maskedText);
  assert.equal(cleanAudit.clean, true);
  assert.equal(cleanAudit.totalHits, 0);
});

test("buildRotationTicket generates actionable secret-free Markdown checklist in EN and KO", () => {
  const fakeKey = "sk-proj-1234567890abcdef1234567890abcdef";
  const fakeDb = "postgresql://admin:SuperSecret99!@db.prod.internal:5432/app";
  const snippet = `OPENAI_API_KEY="${fakeKey}"\nDATABASE_URL="${fakeDb}"\nAWS=AKIAIOSFODNN7EXAMPLE`;

  const ticketEn = buildRotationTicket(snippet, { lang: "en", timestamp: "2027-01-02T00:00:00Z" });
  assert.equal(ticketEn.totalItems, 3);
  assert.ok(ticketEn.markdown.includes("OpenAI"));
  assert.ok(ticketEn.markdown.includes("AWS IAM"));
  assert.ok(ticketEn.markdown.includes("Database Credentials"));
  assert.ok(ticketEn.markdown.includes("https://platform.openai.com/api-keys"));
  // Guarantee ZERO raw secret values leak into the rotation ticket
  assert.ok(!ticketEn.markdown.includes(fakeKey));
  assert.ok(!ticketEn.markdown.includes("SuperSecret99!"));
  assert.ok(!ticketEn.markdown.includes("AKIAIOSFODNN7EXAMPLE"));

  const ticketKo = buildRotationTicket(snippet, { lang: "ko", timestamp: "2027-01-02T00:00:00Z" });
  assert.ok(ticketKo.markdown.includes("시크릿 키 로테이션 티켓"));
  assert.ok(!ticketKo.markdown.includes(fakeKey));
});

test("encryptVault and decryptVault round-trip securely via Web Crypto AES-256-GCM", async () => {
  const sample = 'OPENAI_API_KEY="sk-proj-1234567890abcdef1234567890abcdef"';
  const masked = maskText(sample);
  const envelope = await encryptVault(masked.vault, "correct-horse-battery-staple");

  assert.equal(isEncryptedVault(envelope), true);
  assert.equal(isEncryptedVault(masked.vault), false);
  assert.equal(envelope.cipher, "AES-256-GCM");
  // Ciphertext JSON must never contain plaintext secret
  assert.ok(!JSON.stringify(envelope).includes("sk-proj-1234567890abcdef"));

  const restoredVault = await decryptVault(envelope, "correct-horse-battery-staple");
  assert.deepEqual(restoredVault.tokenToValue, masked.vault.tokenToValue);

  await assert.rejects(() => decryptVault(envelope, "wrong-passphrase"));
  await assert.rejects(() => encryptVault(masked.vault, "   "));
});
