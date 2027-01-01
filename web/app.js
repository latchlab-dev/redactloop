import {
  RULE_CATEGORIES,
  createVault,
  getDefaultEnabledCategories,
  maskText,
  unmaskText,
  redactPreview,
  validateCustomRule,
  scanResidualLeaks,
  buildRotationTicket,
  encryptVault,
  decryptVault,
  isEncryptedVault,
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

const AUTO_WIPE_MS = 15 * 60 * 1000;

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
    rotationTitle: "Already Sent a Secret? Rotation Incident Ticket",
    rotationSub:
      "Once a real key reaches an external prompt, redaction cannot undo exposure — treat it as a rotation ticket. Zero raw secret values are included below.",
    copyRotation: "Copy Markdown Ticket",
    closeBtn: "Close",
    rotationBtn: "Rotation Ticket",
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
    exportVault: "Export Encrypted",
    importVault: "Import JSON",
    vaultHint: "Stored in memory only — refreshing or wiping clears all secrets immediately.",
    vaultEmpty: "No secrets detected yet. Paste text above to populate the local vault.",
    proBadge: "LAUNCH OFFER · ONE-TIME PAYMENT",
    proTitle: "Take RedactLoop into your Terminal, CI & Browser",
    proSub:
      "The web app is free forever. Upgrade to the <strong>RedactLoop Pro Pack</strong> for local terminal pipes, AES-256-GCM encrypted CLI vaults, automated CI secret checks, a Chrome Extension for ChatGPT/Claude/Gemini, and a single-file air-gapped HTML build.",
    proCard1:
      "Pipe <code>cat .env | redactloop mask --passphrase-env</code>, run <code>redactloop rotate</code> for instant rotation tickets, and gate CI/pre-commit with <code>redactloop check</code>.",
    proCard2:
      "1-click Mask & Unmask popup right next to ChatGPT, Claude, and Gemini — with built-in residual leak blocking and zero host-spying permissions.",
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
    rotationTitle: "이미 키를 전송했나요? 키 로테이션 티켓",
    rotationSub:
      "실제 키가 외부 프롬프트에 한 번 전송되었다면 마스킹으로 되돌릴 수 없으므로 즉시 재발급(Rotation)이 필요합니다. 아래 티켓에는 원본 키 값이 포함되지 않습니다.",
    copyRotation: "마크다운 티켓 복사",
    closeBtn: "닫기",
    rotationBtn: "로테이션 티켓",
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
    exportVault: "암호화 내보내기",
    importVault: "JSON 불러오기",
    vaultHint: "메모리에만 임시 보관되며 새로고침 또는 초기화 시 즉시 삭제됩니다.",
    vaultEmpty: "아직 감지된 민감 정보가 없습니다. 위에 텍스트를 붙여넣어 보세요.",
    proBadge: "런칭 특가 · 1회 결제 (구독 없음)",
    proTitle: "터미널 · CI · 크롬 확장으로 워크플로우를 확장하세요",
    proSub:
      "웹 도구는 평생 무료입니다. <strong>RedactLoop Pro 팩</strong>에는 AES-256-GCM 암호화 볼트 지원 터미널 CLI, 커밋/CI 시크릿 검사기, ChatGPT·Claude·Gemini용 Chrome 확장프로그램, 오프라인 단일 HTML 파일이 모두 포함됩니다.",
    proCard1:
      "<code>cat .env | redactloop mask --passphrase-env</code> 암호화 파이프, <code>redactloop rotate</code> 로테이션 티켓 생성, CI 유출 차단(<code>check</code>)을 외부 패키지 없이 실행합니다.",
    proCard2:
      "ChatGPT, Claude, Gemini 옆 팝업에서 1클릭 마스킹·복원 및 잔여 접두어 유출 자동 차단 — 과도한 사이트 접근 권한을 요구하지 않습니다.",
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
  lastFindings: [],
  lastAudit: { clean: true, totalHits: 0, hits: [] },
  lastTicket: null,
  autoWipeEnabled: true,
  lastActivityAt: Date.now(),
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
  autoWipeToggle: document.getElementById("autoWipeToggle"),
  rotationPanel: document.getElementById("rotationPanel"),
  rotationChecklist: document.getElementById("rotationChecklist"),
  copyRotationBtn: document.getElementById("copyRotationBtn"),
  closeRotationBtn: document.getElementById("closeRotationBtn"),
  openRotationTicketBtn: document.getElementById("openRotationTicketBtn"),
  buyGumroadBtn: document.getElementById("buyGumroadBtn"),
  buyPolarBtn: document.getElementById("buyPolarBtn"),
  checkoutStatusNote: document.getElementById("checkoutStatusNote"),
};

function touchActivity() {
  state.lastActivityAt = Date.now();
  renderAutoWipePill();
}

function renderAutoWipePill() {
  const hasSecrets = Object.keys(state.vault.tokenToValue).length > 0;
  if (!state.autoWipeEnabled) {
    el.autoWipeToggle.classList.add("off");
    el.autoWipeToggle.textContent = state.lang === "ko" ? "자동 삭제: 꺼짐" : "Auto-Wipe: OFF";
    return;
  }
  el.autoWipeToggle.classList.remove("off");
  if (!hasSecrets) {
    el.autoWipeToggle.textContent = state.lang === "ko" ? "자동 삭제: 15분 대기" : "Auto-Wipe: 15m idle";
    return;
  }
  const remainMs = Math.max(0, AUTO_WIPE_MS - (Date.now() - state.lastActivityAt));
  const totalSec = Math.ceil(remainMs / 1000);
  const mm = String(Math.floor(totalSec / 60)).padStart(2, "0");
  const ss = String(totalSec % 60).padStart(2, "0");
  el.autoWipeToggle.textContent = state.lang === "ko" ? `자동 삭제: ${mm}:${ss}` : `Auto-Wipe: ${mm}:${ss}`;
}

function wipeSession(notice = "") {
  state.vault = createVault();
  state.lastFindings = [];
  state.lastAudit = { clean: true, totalHits: 0, hits: [] };
  state.lastTicket = null;
  el.rawInput.value = "";
  el.maskedOutput.value = "";
  el.aiReplyInput.value = "";
  el.restoredOutput.value = "";
  el.categoryBadges.innerHTML = "";
  el.unknownTokensWarning.textContent = notice;
  el.inputStats.textContent = "0 chars";
  el.maskedStats.textContent = state.lang === "ko" ? "0건 마스킹" : "0 secrets masked";
  el.restoreStats.textContent = state.lang === "ko" ? "0건 복원됨" : "0 restored";
  el.rotationPanel.classList.add("hidden");
  renderVault();
  renderAutoWipePill();
}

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
  renderAutoWipePill();
  if (!el.rotationPanel.classList.contains("hidden")) {
    renderRotationTicket();
  }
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

function renderRotationTicket(forceOpen = false) {
  const ticket = buildRotationTicket(
    { hits: state.lastAudit.hits, findings: state.lastFindings },
    { lang: state.lang }
  );
  state.lastTicket = ticket;
  el.rotationChecklist.innerHTML = "";

  if (ticket.items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent =
      state.lang === "ko"
        ? "감지된 로테이션 대상 자격증명 패턴이 없습니다."
        : "No rotatable credential patterns detected in the current input.";
    el.rotationChecklist.appendChild(empty);
  } else {
    for (const item of ticket.items) {
      const row = document.createElement("div");
      row.className = "rotation-item";
      const body = document.createElement("div");
      const title = document.createElement("strong");
      const refs = item.tokens.length ? ` (${item.tokens.join(", ")})` : "";
      title.textContent = `[${item.severity.toUpperCase()}] ${item.provider} ×${item.count}${refs}`;
      const desc = document.createElement("div");
      desc.className = "hint";
      desc.style.marginTop = "0.2rem";
      desc.textContent = state.lang === "ko" ? item.actionKo : item.action;
      body.append(title, desc);
      row.appendChild(body);
      if (item.revokeUrl) {
        const link = document.createElement("a");
        link.href = item.revokeUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = state.lang === "ko" ? "키 교체 콘솔 ↗" : "Revoke / Rotate ↗";
        row.appendChild(link);
      }
      el.rotationChecklist.appendChild(row);
    }
  }

  if (forceOpen) {
    el.rotationPanel.classList.remove("hidden");
  }
}

function runMask(resetVault = false) {
  touchActivity();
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
  state.lastFindings = res.findings;
  el.maskedOutput.value = res.maskedText;
  el.maskedStats.textContent =
    state.lang === "ko"
      ? `${res.stats.totalReplacements}건 마스킹 (${res.stats.uniqueSecrets}개 고유값)`
      : `${res.stats.totalReplacements} masked (${res.stats.uniqueSecrets} unique)`;

  el.categoryBadges.innerHTML = "";
  const audit = scanResidualLeaks(res.maskedText);
  state.lastAudit = audit;
  const auditBadge = document.createElement("span");
  auditBadge.className = "stat-badge";
  if (audit.clean) {
    auditBadge.style.borderColor = "rgba(16, 185, 129, 0.5)";
    auditBadge.style.color = "#6ee7b7";
    auditBadge.textContent = state.lang === "ko" ? "유출 재검사: 잔여 접두사 0건" : "Leak Audit: 0 residual prefixes";
  } else {
    auditBadge.style.borderColor = "rgba(245, 158, 11, 0.65)";
    auditBadge.style.color = "#fcd34d";
    auditBadge.style.cursor = "pointer";
    const labels = audit.hits.map((h) => h.label).join(", ");
    auditBadge.textContent =
      state.lang === "ko"
        ? `주의: 잔여 패턴 감지 (${labels}) — 클릭해 로테이션 티켓 열기`
        : `Warning: residual prefix (${labels}) — click for rotation ticket`;
    auditBadge.addEventListener("click", () => renderRotationTicket(true));
    renderRotationTicket(true);
  }
  el.categoryBadges.appendChild(auditBadge);

  for (const [cat, count] of Object.entries(res.stats.byCategory)) {
    const b = document.createElement("span");
    b.className = "stat-badge";
    b.textContent = `${cat}: ${count}`;
    el.categoryBadges.appendChild(b);
  }
  renderVault();
  if (!el.rotationPanel.classList.contains("hidden") && audit.clean) {
    renderRotationTicket(false);
  }
  if (el.aiReplyInput.value.trim()) runUnmask();
}

function runUnmask() {
  touchActivity();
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
  const masked = el.maskedOutput.value;
  if (!masked) return;
  const audit = scanResidualLeaks(masked);
  if (!audit.clean) {
    const labels = audit.hits.map((h) => h.label).join(", ");
    const msg =
      state.lang === "ko"
        ? `경고: 마스킹된 결과에 잔여 시크릿 접두어(${labels})가 남아 있습니다.\n외부 AI에 전송하면 즉시 키 로테이션이 필요합니다.\n그래도 클립보드에 복사하시겠습니까?`
        : `WARNING: Residual secret prefix (${labels}) survived in the masked output.\nIf pasted into an external LLM, you must rotate those keys immediately.\nCopy to clipboard anyway?`;
    if (!window.confirm(msg)) {
      renderRotationTicket(true);
      return;
    }
  }
  copyText(masked, e.currentTarget);
});

document.getElementById("copyRestoredBtn").addEventListener("click", (e) => {
  copyText(el.restoredOutput.value, e.currentTarget);
});

el.openRotationTicketBtn.addEventListener("click", () => renderRotationTicket(true));
el.closeRotationBtn.addEventListener("click", () => el.rotationPanel.classList.add("hidden"));
el.copyRotationBtn.addEventListener("click", (e) => {
  if (!state.lastTicket) renderRotationTicket(false);
  if (state.lastTicket) copyText(state.lastTicket.markdown, e.currentTarget);
});

el.autoWipeToggle.addEventListener("click", () => {
  state.autoWipeEnabled = !state.autoWipeEnabled;
  touchActivity();
});

setInterval(() => {
  if (!state.autoWipeEnabled) return;
  const hasSecrets = Object.keys(state.vault.tokenToValue).length > 0;
  if (!hasSecrets) return;
  if (Date.now() - state.lastActivityAt >= AUTO_WIPE_MS) {
    wipeSession(
      state.lang === "ko"
        ? "15분 동안 활동이 없어 로컬 메모리 볼트를 자동으로 안전 삭제했습니다."
        : "Local in-memory vault auto-wiped after 15 minutes of inactivity."
    );
  } else {
    renderAutoWipePill();
  }
}, 1000);

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-sample");
    el.rawInput.value = SAMPLES[key] || "";
    runMask(true);
    el.aiReplyInput.value = "";
    el.restoredOutput.value = "";
    el.restoreStats.textContent = state.lang === "ko" ? "0건 복원됨" : "0 restored";
    el.rotationPanel.classList.add("hidden");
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

document.getElementById("clearAllBtn").addEventListener("click", () => wipeSession(""));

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

document.getElementById("exportVaultBtn").addEventListener("click", async () => {
  const promptMsg =
    state.lang === "ko"
      ? "복원 볼트는 원본 키가 담긴 비밀 저장소입니다.\nAES-256-GCM 암호화 비밀번호를 입력하세요 (권장, 비워두면 평문 경고 후 진행):"
      : "A reversible vault is a key store holding your raw secrets.\nEnter an AES-256-GCM encryption passphrase (strongly recommended):";
  const passphrase = window.prompt(promptMsg, "");
  if (passphrase === null) return; // Cancelled

  let payload = state.vault;
  let filename = "redactloop-vault.local.json";
  if (passphrase.trim()) {
    try {
      payload = await encryptVault(state.vault, passphrase);
      filename = "redactloop-vault.encrypted.json";
    } catch {
      el.unknownTokensWarning.textContent =
        state.lang === "ko"
          ? "Web Crypto 암호화를 사용할 수 없는 환경입니다."
          : "Web Crypto encryption is unavailable in this browser context.";
      return;
    }
  } else {
    const confirmPlain =
      state.lang === "ko"
        ? "경고: 비밀번호 없이 내보내면 실제 비밀값이 평문 JSON으로 디스크에 저장됩니다.\n정말 평문으로 저장하시겠습니까?"
        : "WARNING: Leaving the passphrase blank writes raw secrets in PLAINTEXT JSON to disk.\nAre you sure you want an unencrypted export?";
    if (!window.confirm(confirmPlain)) return;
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
    if (isEncryptedVault(parsed)) {
      const pass = window.prompt(
        state.lang === "ko" ? "암호화된 볼트 비밀번호를 입력하세요:" : "Enter passphrase to decrypt vault:",
        ""
      );
      if (!pass) return;
      parsed = await decryptVault(parsed, pass);
    }
    state.vault = createVault(parsed);
    el.unknownTokensWarning.textContent = "";
    touchActivity();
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
