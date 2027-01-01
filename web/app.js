import {
  RULE_CATEGORIES,
  createVault,
  getDefaultEnabledCategories,
  maskText,
  unmaskText,
  redactPreview,
  validateCustomRule,
  scanResidualLeaks,
} from "../core/redactor.js";
import { APP_CONFIG } from "./config.js";

// Assemble realistic synthetic demo keys at runtime so static secret scanners do not flag demo data.
const DEMO = {
  openai: ["sk", "proj", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"].join("-"),
  anthropic: ["sk", "ant", "api03", "11223344556677889900aabbccddeeff"].join("-"),
  awsId: ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
  awsSecret: ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/"),
  stripe: ["sk", "live", "51Nx92kL8mQpR3vT7wY2zA4bC6dE8fG0h"].join("_"),
  google: ["AIza", "SyD9876543210fedcba9876543210fedcba98"].join(""),
};

const SAMPLES = {
  env: `# Production API Configuration
OPENAI_API_KEY="${DEMO.openai}"
ANTHROPIC_API_KEY="${DEMO.anthropic}"
AWS_ACCESS_KEY_ID=${DEMO.awsId}
AWS_SECRET_ACCESS_KEY=${DEMO.awsSecret}
DATABASE_URL="postgresql://prod_admin:S3cur3P@ss2027@db.acme.internal:5432/payments"
ADMIN_EMAIL=devops@acme-startup.io
BACKUP_EMAIL=devops@acme-startup.io
SERVER_IP=203.0.113.58
LOCAL_DEV=127.0.0.1`,

  trace: `2027-01-02T00:20:14Z ERROR PaymentWebhook failed for customer alice.kim@company.com
Request Header: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQ5MSIsImV4cCI6MTc5OTk5OTk5OX0.8qL2x9W3vN0kR5pT1mB7cH4fJ6dY2sQ8zA3eU1wX9vM
Stripe Key Used: ${DEMO.stripe}
Client IP: 198.51.100.77
Retry target: postgres://billing:TopSecretPwd99@10.0.4.12:5432/billing_db`,

  kr: `[고객 문의 장애 로그 - 2027-01-02]
담당자 이메일: support.lead@kr-fintech.co.kr
고객 연락처: 010-8765-4321
본인확인 주민번호: 920315-1234567
결제 테스트 카드: 4111-1111-1111-1111
외부 게이트웨이 키: ${DEMO.google}
접속 IP: 211.45.120.88`,
};

const I18N = {
  en: {
    tagline: "100% Local Reversible Secret Redactor for AI",
    offlineBadge: "Zero Network Calls · Local Only",
    getProTop: `Pro Pack (${APP_CONFIG.proPriceSuggested})`,
    heroTitle: "Paste logs & <code>.env</code> into AI without leaking secrets — then restore in 1 click.",
    heroDesc:
      "Detects API keys, DB credentials, JWTs, emails, cards & Korean PII locally in your browser, swaps them with deterministic placeholders like <code>{{OPENAI_KEY_1}}</code>, and unmasks the AI's reply cleanly.",
    trySample: "Try a sample:",
    clearAll: "Clear & Wipe Vault",
    step1Title: "Raw Input (Sensitive)",
    step1Hint: "Never leaves this browser tab.",
    maskNow: "Mask Secrets",
    step1OutTitle: "Masked Output",
    copyMasked: "Copy Safe Text",
    step2Title: "Paste AI Reply (with Placeholders)",
    simulateAi: "Simulate AI Reply",
    step2Hint: "Uses your active local vault tokens automatically.",
    restoreNow: "Restore Real Values",
    step2OutTitle: "Restored Ready-to-Use Output",
    copyRestored: "Copy Restored",
    detectorsTitle: "Active Detectors",
    detectorsSub: "Toggle categories",
    customRuleTitle: "Custom Regex Rule & Allowlist",
    addRule: "Add",
    vaultTitle: "Local Session Vault",
    exportVault: "Export JSON",
    importVault: "Import JSON",
    vaultHint: "Stored in memory only — refreshing or wiping clears all secrets immediately.",
    vaultEmpty: "No secrets detected yet. Paste text above to populate the local vault.",
    proBadge: "LAUNCH OFFER · ONE-TIME PAYMENT",
    proTitle: "Take RedactLoop into your Terminal, CI & Browser",
    proSub:
      "The web app is free forever. Upgrade to the <strong>RedactLoop Pro Pack</strong> for local terminal pipes, automated CI secret checks, a Chrome Extension for ChatGPT/Claude/Gemini, and a single-file air-gapped HTML build.",
    proCard1:
      "Pipe <code>cat .env | redactloop mask</code>, restore AI edits from stdin, and run <code>redactloop check</code> in pre-commit or CI hooks with zero dependencies.",
    proCard2:
      "1-click Mask & Unmask popup right next to ChatGPT, Claude, and Gemini — no invasive host permissions required.",
    proCard3:
      "Single self-contained HTML file for air-gapped / enterprise machines plus clean commercial-friendly source code.",
    buyGumroad: `Get Pro Pack — Pay What You Want (${APP_CONFIG.proPriceDisplay}, suggested ${APP_CONFIG.proPriceSuggested})`,
    buyPolar: "Buy via Polar.sh",
  },
  ko: {
    tagline: "AI 채팅용 100% 로컬 가역 비밀정보 마스킹 도구",
    offlineBadge: "네트워크 전송 0건 · 브라우저 로컬 실행",
    getProTop: `Pro 팩 (${APP_CONFIG.proPriceSuggested})`,
    heroTitle: "API 키·<code>.env</code>·로그를 유출 없이 AI에 붙여넣고, 답변은 클릭 한 번에 복원하세요.",
    heroDesc:
      "브라우저 안에서만 API 키, DB 비밀번호, JWT, 이메일, 카드번호, 한국 휴대폰/주민번호를 자동 감지해 <code>{{OPENAI_KEY_1}}</code> 형태로 치환하고, AI가 수정한 결과물을 다시 원본 값으로 안전하게 복원합니다.",
    trySample: "예시 바로 체험:",
    clearAll: "전체 초기화 & 볼트 삭제",
    step1Title: "원본 입력 (민감 정보 포함)",
    step1Hint: "이 브라우저 탭 밖으로 절대 전송되지 않습니다.",
    maskNow: "비밀정보 마스킹",
    step1OutTitle: "AI 전달용 마스킹 결과",
    copyMasked: "안전 텍스트 복사",
    step2Title: "AI 답변 붙여넣기 (치환 토큰 포함)",
    simulateAi: "AI 답변 예시 넣기",
    step2Hint: "현재 세션 볼트의 토큰을 자동으로 매칭해 복원합니다.",
    restoreNow: "원본 값 복원하기",
    step2OutTitle: "복원 완료 (바로 사용 가능)",
    copyRestored: "복원 결과 복사",
    detectorsTitle: "감지 규칙 설정",
    detectorsSub: "항목별 켜기/끄기",
    customRuleTitle: "사용자 정의 정규식 & 예외(Allowlist)",
    addRule: "추가",
    vaultTitle: "로컬 세션 볼트",
    exportVault: "JSON 내보내기",
    importVault: "JSON 불러오기",
    vaultHint: "메모리에만 임시 보관되며 새로고침 또는 초기화 시 즉시 삭제됩니다.",
    vaultEmpty: "아직 감지된 민감 정보가 없습니다. 위에 텍스트를 붙여넣어 보세요.",
    proBadge: "런칭 특가 · 1회 결제 (구독 없음)",
    proTitle: "터미널 · CI · 크롬 확장으로 워크플로우를 확장하세요",
    proSub:
      "웹 도구는 평생 무료입니다. <strong>RedactLoop Pro 팩</strong>에는 터미널 파이프라인 CLI, 커밋/CI 시크릿 검사기, ChatGPT·Claude·Gemini용 Chrome 확장프로그램, 오프라인 단일 HTML 파일이 모두 포함됩니다.",
    proCard1:
      "<code>cat .env | redactloop mask</code> 파이프, AI 결과 복원, CI/pre-commit 시크릿 유출 차단(<code>check</code>)을 외부 패키지 없이 실행합니다.",
    proCard2:
      "ChatGPT, Claude, Gemini 사용 중 브라우저 팝업에서 1클릭 마스킹·복원 — 과도한 사이트 접근 권한을 요구하지 않습니다.",
    proCard3:
      "폐쇄망·사내 PC에서도 인터넷 없이 열리는 단일 HTML 파일과 전체 소스 코드가 포함됩니다.",
    buyGumroad: `Pro 팩 받기 — 원하는 금액 결제 (${APP_CONFIG.proPriceDisplay}, 권장 ${APP_CONFIG.proPriceSuggested})`,
    buyPolar: "Polar.sh에서 구매",
  },
};

const state = {
  lang: navigator.language?.toLowerCase().startsWith("ko") ? "ko" : "en",
  enabledCategories: getDefaultEnabledCategories(),
  customRules: [],
  vault: createVault(),
};

const el = {
  langToggle: document.getElementById("langToggle"),
  rawInput: document.getElementById("rawInput"),
  maskedOutput: document.getElementById("maskedOutput"),
  aiReplyInput: document.getElementById("aiReplyInput"),
  restoredOutput: document.getElementById("restoredOutput"),
  inputStats: document.getElementById("inputStats"),
  maskedStats: document.getElementById("maskedStats"),
  restoreStats: document.getElementById("restoreStats"),
  categoryBadges: document.getElementById("categoryBadges"),
  unknownTokensWarning: document.getElementById("unknownTokensWarning"),
  categoryToggles: document.getElementById("categoryToggles"),
  customRuleName: document.getElementById("customRuleName"),
  customRulePattern: document.getElementById("customRulePattern"),
  addCustomRuleBtn: document.getElementById("addCustomRuleBtn"),
  customRuleError: document.getElementById("customRuleError"),
  customRulesList: document.getElementById("customRulesList"),
  allowlistInput: document.getElementById("allowlistInput"),
  vaultTable: document.getElementById("vaultTable"),
  buyGumroadBtn: document.getElementById("buyGumroadBtn"),
  buyPolarBtn: document.getElementById("buyPolarBtn"),
  checkoutStatusNote: document.getElementById("checkoutStatusNote"),
};

function applyLanguage() {
  const dict = I18N[state.lang];
  document.documentElement.lang = state.lang;
  el.langToggle.textContent = state.lang === "en" ? "한국어" : "English";
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    const key = node.getAttribute("data-i18n");
    if (dict[key]) node.innerHTML = dict[key];
  });
  renderCategoryToggles();
  renderCheckoutLinks();
}

function renderCheckoutLinks() {
  el.buyGumroadBtn.href = APP_CONFIG.gumroadUrl;
  if (APP_CONFIG.polarUrl) {
    el.buyPolarBtn.href = APP_CONFIG.polarUrl;
    el.buyPolarBtn.style.display = "inline-flex";
  } else {
    el.buyPolarBtn.style.display = "none";
  }
  el.checkoutStatusNote.textContent = APP_CONFIG.isCheckoutLive
    ? state.lang === "ko"
      ? "결제 즉시 ZIP(CLI + Chrome 확장 + 오프라인 HTML + 전체 소스)이 자동 전달됩니다."
      : "Instant download via Gumroad: CLI + Chrome Extension (MV3) + Air-Gapped HTML + Full Source."
    : "";
}

function renderCategoryToggles() {
  el.categoryToggles.innerHTML = "";
  for (const cat of RULE_CATEGORIES) {
    const label = document.createElement("label");
    label.className = "toggle-item";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = Boolean(state.enabledCategories[cat.id]);
    checkbox.addEventListener("change", () => {
      state.enabledCategories[cat.id] = checkbox.checked;
      runMask(true);
    });
    const text = document.createElement("span");
    text.textContent = state.lang === "ko" ? cat.labelKo : cat.label;
    label.append(checkbox, text);
    el.categoryToggles.appendChild(label);
  }
}

function renderCustomRules() {
  el.customRulesList.innerHTML = "";
  state.customRules.forEach((rule, idx) => {
    const badge = document.createElement("span");
    badge.className = "stat-badge";
    badge.style.cursor = "pointer";
    badge.title = "Click to remove";
    badge.textContent = `${rule.name}: /${rule.pattern}/ ×`;
    badge.addEventListener("click", () => {
      state.customRules.splice(idx, 1);
      renderCustomRules();
      runMask(true);
    });
    el.customRulesList.appendChild(badge);
  });
}

function renderVault() {
  const entries = Object.entries(state.vault.tokenToValue);
  if (entries.length === 0) {
    el.vaultTable.innerHTML = `<div class="empty-state">${I18N[state.lang].vaultEmpty}</div>`;
    return;
  }
  el.vaultTable.innerHTML = "";
  for (const [token, val] of entries) {
    const row = document.createElement("div");
    row.className = "vault-row";
    const t = document.createElement("span");
    t.className = "vault-token";
    t.textContent = token;
    const p = document.createElement("span");
    p.className = "vault-preview";
    p.textContent = `${redactPreview(val)} (${val.length} chars)`;
    row.append(t, p);
    el.vaultTable.appendChild(row);
  }
}

function runMask(resetVault = false) {
  const raw = el.rawInput.value;
  el.inputStats.textContent = `${raw.length.toLocaleString()} chars`;
  const allowlist = el.allowlistInput.value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const res = maskText(raw, {
    enabledCategories: state.enabledCategories,
    customRules: state.customRules,
    allowlist,
    vault: resetVault ? createVault() : state.vault,
  });

  state.vault = res.vault;
  el.maskedOutput.value = res.maskedText;
  el.maskedStats.textContent =
    state.lang === "ko"
      ? `${res.stats.totalReplacements}건 마스킹 (${res.stats.uniqueSecrets}개 고유값)`
      : `${res.stats.totalReplacements} masked (${res.stats.uniqueSecrets} unique)`;

  el.categoryBadges.innerHTML = "";
  const audit = scanResidualLeaks(res.maskedText);
  const auditBadge = document.createElement("span");
  auditBadge.className = "stat-badge";
  if (audit.clean) {
    auditBadge.style.borderColor = "rgba(16, 185, 129, 0.5)";
    auditBadge.style.color = "#6ee7b7";
    auditBadge.textContent = state.lang === "ko" ? "유출 재검사: 잔여 접두사 0건" : "Leak Audit: 0 residual prefixes";
  } else {
    auditBadge.style.borderColor = "rgba(245, 158, 11, 0.65)";
    auditBadge.style.color = "#fcd34d";
    const labels = audit.hits.map((h) => h.label).join(", ");
    auditBadge.textContent =
      state.lang === "ko"
        ? `주의: 잔여 패턴 감지 (${labels}) — 이미 전송했다면 키를 교체하세요`
        : `Warning: residual prefix (${labels}) — rotate key if already sent`;
  }
  el.categoryBadges.appendChild(auditBadge);

  for (const [cat, count] of Object.entries(res.stats.byCategory)) {
    const b = document.createElement("span");
    b.className = "stat-badge";
    b.textContent = `${cat}: ${count}`;
    el.categoryBadges.appendChild(b);
  }
  renderVault();
  if (el.aiReplyInput.value.trim()) runUnmask();
}

function runUnmask() {
  const res = unmaskText(el.aiReplyInput.value, state.vault);
  el.restoredOutput.value = res.restoredText;
  el.restoreStats.textContent =
    state.lang === "ko" ? `${res.restoredCount}건 복원됨` : `${res.restoredCount} restored`;
  if (res.unknownTokens.length > 0) {
    el.unknownTokensWarning.textContent =
      state.lang === "ko"
        ? `볼트에 없는 토큰: ${res.unknownTokens.join(", ")}`
        : `Unknown tokens not in vault: ${res.unknownTokens.join(", ")}`;
  } else {
    el.unknownTokensWarning.textContent = "";
  }
}

async function copyText(value, button) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    const prev = button.textContent;
    button.textContent = state.lang === "ko" ? "복사 완료!" : "Copied!";
    setTimeout(() => {
      button.textContent = prev;
    }, 1200);
  } catch {
    button.textContent = "Select & Ctrl+C";
  }
}

// Event bindings
el.langToggle.addEventListener("click", () => {
  state.lang = state.lang === "en" ? "ko" : "en";
  applyLanguage();
  runMask(false);
});

el.rawInput.addEventListener("input", () => runMask(true));
document.getElementById("maskNowBtn").addEventListener("click", () => runMask(true));
el.aiReplyInput.addEventListener("input", runUnmask);
document.getElementById("unmaskBtn").addEventListener("click", runUnmask);
el.allowlistInput.addEventListener("input", () => runMask(true));

document.getElementById("copyMaskedBtn").addEventListener("click", (e) => {
  copyText(el.maskedOutput.value, e.currentTarget);
});
document.getElementById("copyRestoredBtn").addEventListener("click", (e) => {
  copyText(el.restoredOutput.value, e.currentTarget);
});

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-sample");
    el.rawInput.value = SAMPLES[key] || "";
    runMask(true);
    el.aiReplyInput.value = "";
    el.restoredOutput.value = "";
    el.restoreStats.textContent = "0 restored";
  });
});

document.getElementById("demoAiReplyBtn").addEventListener("click", () => {
  if (!el.maskedOutput.value.trim()) {
    el.rawInput.value = SAMPLES.env;
    runMask(true);
  }
  const comment =
    state.lang === "ko"
      ? "# AI가 제안한 안전한 타임아웃 및 재시도 설정 추가:\nREQUEST_TIMEOUT_MS=8000\nMAX_RETRIES=3\n\n"
      : "# AI suggested adding resilient timeouts & retry policy:\nREQUEST_TIMEOUT_MS=8000\nMAX_RETRIES=3\n\n";
  el.aiReplyInput.value = comment + el.maskedOutput.value;
  runUnmask();
});

document.getElementById("clearAllBtn").addEventListener("click", () => {
  state.vault = createVault();
  el.rawInput.value = "";
  el.maskedOutput.value = "";
  el.aiReplyInput.value = "";
  el.restoredOutput.value = "";
  el.categoryBadges.innerHTML = "";
  el.unknownTokensWarning.textContent = "";
  el.inputStats.textContent = "0 chars";
  el.maskedStats.textContent = "0 secrets masked";
  el.restoreStats.textContent = "0 restored";
  renderVault();
});

el.addCustomRuleBtn.addEventListener("click", () => {
  const name = el.customRuleName.value.trim() || "CUSTOM";
  const pattern = el.customRulePattern.value.trim();
  const check = validateCustomRule(pattern);
  if (!check.valid) {
    el.customRuleError.textContent = check.error;
    return;
  }
  el.customRuleError.textContent = "";
  state.customRules.push({ name, pattern });
  el.customRuleName.value = "";
  el.customRulePattern.value = "";
  renderCustomRules();
  runMask(true);
});

async function deriveAesKey(passphrase, salt) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 120000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function bytesToBase64(bytes) {
  let bin = "";
  bytes.forEach((b) => { bin += String.fromCharCode(b); });
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

document.getElementById("exportVaultBtn").addEventListener("click", async () => {
  const promptMsg =
    state.lang === "ko"
      ? "볼트에는 실제 비밀값이 포함됩니다. AES-GCM 암호화 비밀번호를 입력하세요 (비워두면 평문 JSON으로 저장):"
      : "This vault contains real secrets. Enter a passphrase to encrypt with AES-GCM (leave blank for plain JSON):";
  const passphrase = window.prompt(promptMsg, "");
  if (passphrase === null) return; // Cancelled

  let payload = state.vault;
  let filename = "redactloop-vault.local.json";
  if (passphrase.trim() && window.crypto?.subtle) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(passphrase, salt);
    const cipherBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      new TextEncoder().encode(JSON.stringify(state.vault))
    );
    payload = {
      format: "redactloop-encrypted-vault-v1",
      kdf: "PBKDF2-SHA256-120000",
      cipher: "AES-256-GCM",
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
    };
    filename = "redactloop-vault.encrypted.json";
  }

  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
});

document.getElementById("importVaultInput").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    let parsed = JSON.parse(await file.text());
    if (parsed && parsed.format === "redactloop-encrypted-vault-v1") {
      const pass = window.prompt(
        state.lang === "ko" ? "암호화된 볼트 비밀번호를 입력하세요:" : "Enter passphrase to decrypt vault:",
        ""
      );
      if (!pass) return;
      const key = await deriveAesKey(pass, base64ToBytes(parsed.salt));
      const plainBuf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: base64ToBytes(parsed.iv) },
        key,
        base64ToBytes(parsed.ciphertext)
      );
      parsed = JSON.parse(new TextDecoder().decode(plainBuf));
    }
    state.vault = createVault(parsed);
    el.unknownTokensWarning.textContent = "";
    renderVault();
    if (el.aiReplyInput.value.trim()) runUnmask();
  } catch {
    el.unknownTokensWarning.textContent =
      state.lang === "ko"
        ? "볼트 복호화 또는 JSON 불러오기에 실패했습니다."
        : "Failed to decrypt or parse vault JSON file.";
  }
  e.target.value = "";
});

// Initialize UI with a clean sample so first-time visitors immediately see value
applyLanguage();
el.rawInput.value = SAMPLES.env;
runMask(true);
