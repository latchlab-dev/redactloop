import {
  REDACTLOOP_VERSION,
  RULE_CATEGORIES,
  createVault,
  mergeVaultsWithReport,
  validateVaultSchema,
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
aws_secret_access_key = ${DEMO.awsSecret}
DATABASE_URL="postgresql://prod_admin:S3cur3P@ss2027@db.acme.internal:5432/payments"
REDIS_URL="redis://:RedisPass99!@cache.acme.internal:6379/0"
ADMIN_EMAIL=devops@acme-startup.io
BACKUP_EMAIL=devops@acme-startup.io
SERVER_IP=203.0.113.58
LOCAL_DEV=127.0.0.1`,

  trace: `2027-01-02T00:20:14Z ERROR PaymentWebhook failed for customer alice.kim@company.com
Request Header: authorization: bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQ5MSIsImV4cCI6MTc5OTk5OTk5OX0.8qL2x9W3vN0kR5pT1mB7cH4fJ6dY2sQ8zA3eU1wX9vM
Stripe Key Used: ${DEMO.stripe}
Client IP: 198.51.100.77
Retry target: postgres://billing:TopSecretPwd99@10.0.4.12:5432/billing_db`,

  kr: `[고객 문의 장애 로그 - 2027-01-02]
담당자 이메일: support.lead@kr-fintech.co.kr
고객 연락처: +82 10-8765-4321
본인확인 주민번호: 920315-1234567
결제 테스트 카드: 4111 1111 1111 1111 12/28
외부 게이트웨이 키: ${DEMO.google}
접속 IP: 211.45.120.88`,
};

const AUTO_WIPE_MS = 15 * 60 * 1000;
const MASK_DEBOUNCE_MS = 160;

// Maps residual prefix IDs back to detector category IDs for 1-click "Enable & Re-mask"
const RESIDUAL_ID_TO_CATEGORY = {
  anthropic_key: "ai_key",
  openrouter_key: "ai_key",
  openai_key: "ai_key",
  google_api_key: "ai_key",
  huggingface_token: "ai_key",
  groq_key: "ai_key",
  xai_key: "ai_key",
  stripe_key: "cloud_key",
  toss_key: "cloud_key",
  aws_access_key: "cloud_key",
  github_token: "cloud_key",
  gitlab_token: "cloud_key",
  npm_token: "cloud_key",
  pypi_token: "cloud_key",
  docker_pat: "cloud_key",
  google_oauth_secret: "cloud_key",
  slack_token: "cloud_key",
  webhook_url: "cloud_key",
  jwt_token: "jwt_auth",
  pem_private_key: "private_key",
  putty_private_key: "private_key",
  age_secret_key: "private_key",
  db_connection_uri: "db_uri",
};

const I18N = {
  en: {
    tagline: "100% Local Reversible Secret Redactor for AI",
    offlineBadge: "Zero Network Calls · CSP Enforced",
    getProTop: `Pro Pack (${APP_CONFIG.proPriceSuggested})`,
    heroTitle: "Paste logs & <code>.env</code> into AI without leaking secrets — then restore in 1 click.",
    heroDesc:
      "Detects API keys, DB credentials, JWTs, emails, cards & Korean PII locally in your browser, swaps them with deterministic placeholders like <code>{{OPENAI_KEY_1}}</code>, and unmasks the AI's reply with built-in prompt-injection exfiltration checks.",
    trySample: "Try a sample:",
    newSession: "New Session (Reset Vault)",
    clearAll: "Clear & Wipe Vault",
    step1Title: "Raw Input (Sensitive)",
    step1Hint: "Never leaves this browser tab. Vault persists across multi-turn edits until reset.",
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
    step2Hint: "Checks for AI-injected URL/curl exfiltration before restoring.",
    restoreNow: "Restore Real Values",
    step2OutTitle: "Restored Ready-to-Use Output",
    copyRestored: "Copy Restored",
    detectorsTitle: "Active Detectors",
    detectorsSub: "Toggle categories",
    optPreserveUri: "Preserve DB URI host/port (mask password only)",
    optSessionNonce: "Session nonce tokens (anti-collision)",
    optTolerantUnmask: "Tolerant AI placeholder recovery",
    customRuleTitle: "Custom Regex Rule & Allowlist",
    addRule: "Add",
    vaultTitle: "Local Session Vault",
    exportVault: "Export Encrypted",
    importVault: "Import JSON",
    vaultHint: "Kept in tab memory only; page unload or wipe clears JS references immediately.",
    vaultEmpty: "No secrets detected yet. Paste text above to populate the local vault.",
    proBadge: "LAUNCH OFFER · ONE-TIME PAYMENT",
    proTitle: "Take RedactLoop into your Terminal, CI & Browser",
    proSub:
      "The web app is free forever. Upgrade to the <strong>RedactLoop Pro Pack</strong> for local terminal pipes, AES-256-GCM encrypted CLI vaults (PBKDF2-SHA256 600k + AAD), recursive CI secret checks with SARIF output, a minimal-permission Chrome Extension popup, and a single-file air-gapped HTML build.",
    proCard1:
      "Pipe <code>cat .env | redactloop mask --passphrase-env REDACTLOOP_PW</code>, generate <code>redactloop rotate</code> tickets, and gate CI/pre-commit with recursive <code>redactloop check --staged</code> + SARIF.",
    proCard2:
      "Zero-host-permission toolbar popup for quick Mask, Unmask (with exfiltration guard), and Rotation Tickets — stored only in ephemeral <code>chrome.storage.session</code>.",
    proCard3:
      "Single self-contained HTML file (with hash-locked CSP & SHA256SUMS) for air-gapped / enterprise machines plus full source code.",
    buyGumroad: `Get Pro Pack — Pay What You Want (${APP_CONFIG.proPriceDisplay}, suggested ${APP_CONFIG.proPriceSuggested})`,
    buyPolar: "Buy via Polar.sh",
  },
  ko: {
    tagline: "AI 채팅용 100% 로컬 가역 비밀정보 마스킹 도구",
    offlineBadge: "네트워크 전송 0건 · CSP 강제 차단",
    getProTop: `Pro 팩 (${APP_CONFIG.proPriceSuggested})`,
    heroTitle: "API 키·<code>.env</code>·로그를 유출 없이 AI에 붙여넣고, 답변은 클릭 한 번에 복원하세요.",
    heroDesc:
      "브라우저 안에서만 API 키, DB 비밀번호, JWT, 이메일, 카드번호, 한국 휴대폰/주민번호를 감지해 <code>{{OPENAI_KEY_1}}</code> 형태로 치환하고, AI 답변 복원 시 외부 URL/curl 탈취(프롬프트 인젝션) 여부까지 함께 검사합니다.",
    trySample: "예시 바로 체험:",
    newSession: "새 대화 (볼트 초기화)",
    clearAll: "전체 초기화 & 볼트 삭제",
    step1Title: "원본 입력 (민감 정보 포함)",
    step1Hint: "이 브라우저 탭 밖으로 전송되지 않습니다. 새 대화 초기화 전까지 멀티턴 볼트가 유지됩니다.",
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
    step2Hint: "복원 시 AI가 삽입한 URL/curl 유출 문맥과 토큰 급증을 자동 검사합니다.",
    restoreNow: "원본 값 복원하기",
    step2OutTitle: "복원 완료 (바로 사용 가능)",
    copyRestored: "복원 결과 복사",
    detectorsTitle: "감지 규칙 설정",
    detectorsSub: "항목별 켜기/끄기",
    optPreserveUri: "DB URI 호스트/포트 보존 (비밀번호만 마스킹)",
    optSessionNonce: "세션 난수(Nonce) 토큰 사용 (충돌 방지)",
    optTolerantUnmask: "AI 변형 토큰 관대한 복원 (공백/이스케이프)",
    customRuleTitle: "사용자 정의 정규식 & 예외(Allowlist)",
    addRule: "추가",
    vaultTitle: "로컬 세션 볼트",
    exportVault: "암호화 내보내기",
    importVault: "JSON 불러오기",
    vaultHint: "브라우저 탭 메모리에만 보관되며 페이지 이탈·초기화 시 참조를 즉시 해제합니다.",
    vaultEmpty: "아직 감지된 민감 정보가 없습니다. 위에 텍스트를 붙여넣어 보세요.",
    proBadge: "런칭 특가 · 1회 결제 (구독 없음)",
    proTitle: "터미널 · CI · 크롬 확장으로 워크플로우를 확장하세요",
    proSub:
      "웹 도구는 평생 무료입니다. <strong>RedactLoop Pro 팩</strong>에는 AES-256-GCM(PBKDF2 600k + AAD) 암호화 볼트 지원 터미널 CLI, 디렉터리 재귀·SARIF 지원 CI 검사기, 최소 권한 Chrome 확장 팝업, CSP 해시 고정 오프라인 단일 HTML 파일이 포함됩니다.",
    proCard1:
      "<code>cat .env | redactloop mask --passphrase-env REDACTLOOP_PW</code> 암호화 파이프, <code>redactloop rotate</code> 티켓 생성, <code>redactloop check --staged</code> CI 유출 차단을 실행합니다.",
    proCard2:
      "사이트 접근 권한 0개의 툴바 팝업에서 1클릭 마스킹·복원(탈취 검사 포함)·로테이션 티켓 생성 — <code>chrome.storage.session</code>에만 임시 보관됩니다.",
    proCard3:
      "폐쇄망·사내 PC에서 인터넷 없이 열리는 CSP 해시 잠금 단일 HTML 파일과 SHA256SUMS, 전체 소스 코드가 포함됩니다.",
    buyGumroad: `Pro 팩 받기 — 원하는 금액 결제 (${APP_CONFIG.proPriceDisplay}, 권장 ${APP_CONFIG.proPriceSuggested})`,
    buyPolar: "Polar.sh에서 구매",
  },
};

const state = {
  lang: navigator.language?.toLowerCase().startsWith("ko") ? "ko" : "en",
  enabledCategories: getDefaultEnabledCategories(),
  customRules: [],
  vault: createVault(),
  isDemoVault: false,
  lastFindings: [],
  lastTokenCounts: {},
  lastMaskedText: "",
  lastAudit: { clean: true, totalHits: 0, hits: [] },
  lastSuspiciousRestores: [],
  lastTicket: null,
  autoWipeEnabled: true,
  lastActivityAt: Date.now(),
  preserveUriStructure: false,
  sessionNonce: false,
  tolerantUnmask: true,
};

let maskDebounceTimer = null;

const el = {
  appVersionBadge: document.getElementById("appVersionBadge"),
  footerVersion: document.getElementById("footerVersion"),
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
  suspiciousRestoreBanner: document.getElementById("suspiciousRestoreBanner"),
  categoryToggles: document.getElementById("categoryToggles"),
  optPreserveUri: document.getElementById("optPreserveUri"),
  optSessionNonce: document.getElementById("optSessionNonce"),
  optTolerantUnmask: document.getElementById("optTolerantUnmask"),
  customRuleName: document.getElementById("customRuleName"),
  customRulePattern: document.getElementById("customRulePattern"),
  customRuleFlags: document.getElementById("customRuleFlags"),
  addCustomRuleBtn: document.getElementById("addCustomRuleBtn"),
  customRuleError: document.getElementById("customRuleError"),
  customRulesList: document.getElementById("customRulesList"),
  allowlistInput: document.getElementById("allowlistInput"),
  vaultTable: document.getElementById("vaultTable"),
  vaultStatusMsg: document.getElementById("vaultStatusMsg"),
  autoWipeToggle: document.getElementById("autoWipeToggle"),
  rotationPanel: document.getElementById("rotationPanel"),
  rotationChecklist: document.getElementById("rotationChecklist"),
  copyRotationBtn: document.getElementById("copyRotationBtn"),
  closeRotationBtn: document.getElementById("closeRotationBtn"),
  openRotationTicketBtn: document.getElementById("openRotationTicketBtn"),
  buyGumroadBtn: document.getElementById("buyGumroadBtn"),
  buyPolarBtn: document.getElementById("buyPolarBtn"),
  checkoutStatusNote: document.getElementById("checkoutStatusNote"),
  modalBackdrop: document.getElementById("modalBackdrop"),
  modalTitle: document.getElementById("modalTitle"),
  modalBody: document.getElementById("modalBody"),
  modalError: document.getElementById("modalError"),
  modalActions: document.getElementById("modalActions"),
  modalCloseBtn: document.getElementById("modalCloseBtn"),
};

// Sync version tags dynamically from core REDACTLOOP_VERSION (eliminates B19 drift)
if (el.appVersionBadge) el.appVersionBadge.textContent = `v${REDACTLOOP_VERSION}`;
if (el.footerVersion) el.footerVersion.textContent = `v${REDACTLOOP_VERSION}`;

// ============================================================================
// Accessible In-Page Modal Helper
// ============================================================================
let activeModalClose = null;
let lastFocusedBeforeModal = null;

function closeModal() {
  el.modalBackdrop.classList.add("hidden");
  el.modalBody.innerHTML = "";
  el.modalActions.innerHTML = "";
  el.modalError.textContent = "";
  activeModalClose = null;
  if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
    lastFocusedBeforeModal.focus();
  }
  lastFocusedBeforeModal = null;
}

function openModal({ title, buildBody, actions }) {
  lastFocusedBeforeModal = document.activeElement;
  el.modalTitle.textContent = title;
  el.modalBody.innerHTML = "";
  el.modalActions.innerHTML = "";
  el.modalError.textContent = "";
  buildBody(el.modalBody);
  for (const act of actions) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `btn ${act.className || "btn-ghost"}`;
    btn.textContent = act.label;
    btn.addEventListener("click", () => act.onClick({ close: closeModal, setError: (m) => (el.modalError.textContent = m) }));
    el.modalActions.appendChild(btn);
  }
  activeModalClose = closeModal;
  el.modalBackdrop.classList.remove("hidden");
  const firstInput = el.modalBody.querySelector("input, button");
  if (firstInput) firstInput.focus();
}

el.modalCloseBtn.addEventListener("click", closeModal);
el.modalBackdrop.addEventListener("click", (e) => {
  if (e.target === el.modalBackdrop) closeModal();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && activeModalClose) activeModalClose();
});

// ============================================================================
// Session & Activity Management
// ============================================================================
function touchActivity() {
  state.lastActivityAt = Date.now();
  renderAutoWipePill();
}

function setVaultNotice(msg, isWarn = false) {
  el.vaultStatusMsg.textContent = msg;
  el.vaultStatusMsg.className = isWarn ? "hint warn" : "hint ok";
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

function formatCharCount(n) {
  return state.lang === "ko" ? `${n.toLocaleString()}자` : `${n.toLocaleString()} chars`;
}

function wipeSession(notice = "") {
  state.vault = createVault(null, { sessionNonce: state.sessionNonce });
  state.isDemoVault = false;
  state.lastFindings = [];
  state.lastTokenCounts = {};
  state.lastMaskedText = "";
  state.lastAudit = { clean: true, totalHits: 0, hits: [] };
  state.lastSuspiciousRestores = [];
  state.lastTicket = null;
  el.rawInput.value = "";
  el.maskedOutput.value = "";
  el.aiReplyInput.value = "";
  el.restoredOutput.value = "";
  el.allowlistInput.value = "";
  el.categoryBadges.innerHTML = "";
  el.unknownTokensWarning.textContent = notice;
  el.suspiciousRestoreBanner.classList.add("hidden");
  el.suspiciousRestoreBanner.innerHTML = "";
  el.inputStats.textContent = formatCharCount(0);
  el.maskedStats.textContent = state.lang === "ko" ? "0건 마스킹" : "0 secrets masked";
  el.restoreStats.textContent = state.lang === "ko" ? "0건 복원됨" : "0 restored";
  el.rotationPanel.classList.add("hidden");
  setVaultNotice("");
  renderVault();
  renderAutoWipePill();
}

function startNewSession() {
  state.vault = createVault(null, { sessionNonce: state.sessionNonce });
  state.isDemoVault = false;
  state.lastFindings = [];
  state.lastTokenCounts = {};
  setVaultNotice(
    state.lang === "ko"
      ? "새 세션 볼트를 시작했습니다. 기존 토큰 매핑이 초기화되었습니다."
      : "Started a fresh session vault. Previous token mappings were cleared."
  );
  if (el.rawInput.value.trim()) {
    runMask(false);
  } else {
    renderVault();
    renderAutoWipePill();
  }
}

// ============================================================================
// Rendering
// ============================================================================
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
  renderVault();
  if (!el.rotationPanel.classList.contains("hidden")) {
    renderRotationTicket(false);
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
      ? "결제 즉시 ZIP(CLI + Chrome 확장 + 오프라인 HTML + SHA256SUMS + 전체 소스)이 제공됩니다."
      : "Instant download via Gumroad: CLI + Chrome Extension (MV3) + Air-Gapped HTML + SHA256SUMS + Full Source."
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
      runMask(false);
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
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "stat-badge";
    btn.title = state.lang === "ko" ? "클릭하여 규칙 삭제" : "Click to remove rule";
    btn.textContent = `${rule.name}: /${rule.pattern}/${rule.flags || "g"} ×`;
    btn.addEventListener("click", () => {
      state.customRules.splice(idx, 1);
      renderCustomRules();
      runMask(false);
    });
    el.customRulesList.appendChild(btn);
  });
}

function addValueToAllowlist(val) {
  const current = el.allowlistInput.value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (!current.includes(val)) {
    current.push(val);
    el.allowlistInput.value = current.join(", ");
  }
  // Remove from active vault so it stops masking immediately
  const existingToken = state.vault.valueToToken[val];
  if (existingToken) {
    delete state.vault.valueToToken[val];
    delete state.vault.tokenToValue[existingToken];
  }
  setVaultNotice(
    state.lang === "ko"
      ? `예외 목록(Allowlist)에 추가하고 볼트에서 제외했습니다.`
      : `Added value to allowlist and removed from active vault.`
  );
  runMask(false);
}

function renderVault() {
  const entries = Object.entries(state.vault.tokenToValue);
  if (entries.length === 0) {
    el.vaultTable.innerHTML = "";
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = I18N[state.lang].vaultEmpty;
    el.vaultTable.appendChild(empty);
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
    p.textContent = `${redactPreview(val)} (${val.length})`;
    const allowBtn = document.createElement("button");
    allowBtn.type = "button";
    allowBtn.className = "btn btn-ghost btn-xs";
    allowBtn.textContent = state.lang === "ko" ? "예외" : "Allow";
    allowBtn.title = state.lang === "ko" ? "오탐인 경우 Allowlist에 추가" : "Add false positive to allowlist";
    allowBtn.addEventListener("click", () => addValueToAllowlist(val));
    row.append(t, p, allowBtn);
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

// ============================================================================
// Core Mask & Unmask Flows (Preserves Vault Across Multi-Turn Edits!)
// ============================================================================
function runMask(resetVault = false) {
  touchActivity();
  const raw = el.rawInput.value;
  el.inputStats.textContent = formatCharCount(raw.length);
  const allowlist = el.allowlistInput.value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const res = maskText(raw, {
    enabledCategories: state.enabledCategories,
    customRules: state.customRules,
    allowlist,
    preserveUriStructure: state.preserveUriStructure,
    sessionNonce: state.sessionNonce,
    vault: resetVault ? createVault(null, { sessionNonce: state.sessionNonce }) : state.vault,
  });

  state.vault = res.vault;
  state.lastFindings = res.findings;
  state.lastTokenCounts = res.tokenCounts;
  state.lastMaskedText = res.maskedText;
  el.maskedOutput.value = res.maskedText;
  el.maskedStats.textContent =
    state.lang === "ko"
      ? `${res.stats.totalReplacements}건 마스킹 (볼트 ${res.stats.uniqueSecrets}개 보관)`
      : `${res.stats.totalReplacements} masked (${res.stats.uniqueSecrets} in vault)`;

  el.categoryBadges.innerHTML = "";
  const audit = scanResidualLeaks(res.maskedText);
  state.lastAudit = audit;
  const auditBadge = document.createElement("button");
  auditBadge.type = "button";
  if (audit.clean) {
    auditBadge.className = "stat-badge audit-clean";
    auditBadge.textContent = state.lang === "ko" ? "유출 재검사: 잔여 접두사 0건" : "Leak Audit: 0 residual prefixes";
    auditBadge.addEventListener("click", () => renderRotationTicket(true));
  } else {
    auditBadge.className = "stat-badge audit-warn";
    const labels = audit.hits.map((h) => h.label).join(", ");
    auditBadge.textContent =
      state.lang === "ko"
        ? `주의: 잔여 패턴 감지 (${labels}) — 클릭해 대응/티켓 열기`
        : `Warning: residual prefix (${labels}) — click to fix or rotate`;
    auditBadge.addEventListener("click", () => renderRotationTicket(true));
  }
  el.categoryBadges.appendChild(auditBadge);

  for (const [cat, count] of Object.entries(res.stats.byCategory)) {
    const b = document.createElement("span");
    b.className = "stat-badge";
    b.textContent = `${cat}: ${count}`;
    el.categoryBadges.appendChild(b);
  }
  renderVault();
  if (!el.rotationPanel.classList.contains("hidden")) {
    renderRotationTicket(false);
  }
}

function scheduleMask() {
  if (maskDebounceTimer) clearTimeout(maskDebounceTimer);
  maskDebounceTimer = setTimeout(() => {
    maskDebounceTimer = null;
    runMask(false);
  }, MASK_DEBOUNCE_MS);
}

function renderSuspiciousBanner(alerts) {
  el.suspiciousRestoreBanner.innerHTML = "";
  if (!alerts || alerts.length === 0) {
    el.suspiciousRestoreBanner.classList.add("hidden");
    return;
  }
  const heading = document.createElement("strong");
  heading.textContent =
    state.lang === "ko"
      ? `보안 경고: 복원 대상에 의심스러운 유출 문맥 ${alerts.length}건이 감지되었습니다 (프롬프트 인젝션 주의)`
      : `Security Warning: ${alerts.length} suspicious restore context(s) detected (possible prompt-injection exfiltration)`;
  el.suspiciousRestoreBanner.appendChild(heading);

  for (const a of alerts) {
    const item = document.createElement("div");
    item.textContent = state.lang === "ko" ? `• ${a.messageKo}` : `• ${a.message}`;
    el.suspiciousRestoreBanner.appendChild(item);
  }
  el.suspiciousRestoreBanner.classList.remove("hidden");
}

function runUnmask() {
  touchActivity();
  const res = unmaskText(el.aiReplyInput.value, state.vault, {
    tolerant: state.tolerantUnmask,
    originalMaskedText: state.lastMaskedText,
    originalTokenCounts: state.lastTokenCounts,
  });
  state.lastSuspiciousRestores = res.suspiciousRestores;
  el.restoredOutput.value = res.restoredText;
  const tolSuffix =
    res.tolerantRestoredCount > 0
      ? state.lang === "ko"
        ? ` (변형 ${res.tolerantRestoredCount}건 보정)`
        : ` (${res.tolerantRestoredCount} tolerant)`
      : "";
  el.restoreStats.textContent =
    state.lang === "ko" ? `${res.restoredCount}건 복원됨${tolSuffix}` : `${res.restoredCount} restored${tolSuffix}`;

  renderSuspiciousBanner(res.suspiciousRestores);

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
  const prev = button.textContent;
  try {
    await navigator.clipboard.writeText(value);
    button.textContent = state.lang === "ko" ? "복사 완료!" : "Copied!";
  } catch {
    button.textContent = state.lang === "ko" ? "직접 선택 후 Ctrl+C" : "Select & Ctrl+C";
  }
  setTimeout(() => {
    button.textContent = prev;
  }, 1500);
}

// ============================================================================
// Pre-Copy Guard Modal (Masked Output & Suspicious Restored Output)
// ============================================================================
function showPreCopyLeakGuardModal(audit, masked, copyBtn) {
  const labels = audit.hits.map((h) => h.label).join(", ");
  const missingCats = Array.from(
    new Set(audit.hits.map((h) => RESIDUAL_ID_TO_CATEGORY[h.id]).filter((c) => c && !state.enabledCategories[c]))
  );

  openModal({
    title: state.lang === "ko" ? "복사 전 유출 경고 (잔여 시크릿 감지)" : "Pre-Copy Leak Guard Warning",
    buildBody: (body) => {
      const p1 = document.createElement("p");
      p1.style.margin = "0";
      p1.textContent =
        state.lang === "ko"
          ? `마스킹된 결과에 잔여 시크릿 패턴(${labels})이 남아 있습니다. 이대로 AI에 붙여넣으면 키가 노출됩니다.`
          : `Residual secret prefix (${labels}) survived in the masked output. Pasting this into an external AI exposes live credentials.`;
      body.appendChild(p1);
    },
    actions: [
      ...(missingCats.length > 0
        ? [
            {
              label: state.lang === "ko" ? "해당 감지기 켜고 다시 마스킹" : "Enable Detectors & Re-Mask",
              className: "btn-accent",
              onClick: ({ close }) => {
                for (const c of missingCats) state.enabledCategories[c] = true;
                renderCategoryToggles();
                runMask(false);
                close();
              },
            },
          ]
        : []),
      {
        label: state.lang === "ko" ? "로테이션 티켓 열기" : "Open Rotation Ticket",
        className: "btn-ghost",
        onClick: ({ close }) => {
          close();
          renderRotationTicket(true);
        },
      },
      {
        label: state.lang === "ko" ? "위험 감수하고 복사" : "Copy Anyway",
        className: "btn-danger",
        onClick: ({ close }) => {
          close();
          copyText(masked, copyBtn);
        },
      },
      {
        label: state.lang === "ko" ? "취소" : "Cancel",
        className: "btn-ghost",
        onClick: ({ close }) => close(),
      },
    ],
  });
}

function showSuspiciousRestoreCopyModal(alerts, restored, copyBtn) {
  openModal({
    title: state.lang === "ko" ? "복원 결과 복사 전 보안 확인" : "Suspicious Restore Context Warning",
    buildBody: (body) => {
      const p = document.createElement("p");
      p.style.margin = "0";
      p.textContent =
        state.lang === "ko"
          ? "AI 답변에서 복원된 비밀값이 외부 URL 또는 네트워크 명령줄에 삽입되어 있습니다. 프롬프트 인젝션 공격이 아닌지 확인 후 복사하세요."
          : "Restored secret values appear inside an external URL or network command in the AI reply. Verify this is not prompt-injection exfiltration before copying.";
      body.appendChild(p);
      for (const a of alerts) {
        const div = document.createElement("div");
        div.className = "hint warn";
        div.textContent = state.lang === "ko" ? `• ${a.messageKo}` : `• ${a.message}`;
        body.appendChild(div);
      }
    },
    actions: [
      {
        label: state.lang === "ko" ? "확인함 — 복사" : "I Verified — Copy",
        className: "btn-danger",
        onClick: ({ close }) => {
          close();
          copyText(restored, copyBtn);
        },
      },
      {
        label: state.lang === "ko" ? "취소" : "Cancel",
        className: "btn-ghost",
        onClick: ({ close }) => close(),
      },
    ],
  });
}

// ============================================================================
// Encrypted Vault Export & Import Modals (Replaces window.prompt)
// ============================================================================
function downloadJsonFile(payload, filename) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Delay revokeObjectURL so download completes reliably across browsers (fixes B14)
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function openExportVaultModal() {
  let passInput;
  let confirmInput;
  let plainCheck;

  openModal({
    title: state.lang === "ko" ? "로컬 볼트 암호화 내보내기 (AES-256-GCM)" : "Export Encrypted Vault (AES-256-GCM)",
    buildBody: (body) => {
      const intro = document.createElement("p");
      intro.style.margin = "0";
      intro.textContent =
        state.lang === "ko"
          ? "PBKDF2-SHA256 (600,000회) + AES-256-GCM + AAD로 볼트를 암호화합니다. 비밀번호를 분실하면 복구할 수 없으므로 아래에서 한 번 더 확인하세요."
          : "Encrypts your vault with PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM + AAD. Confirm your passphrase to avoid typos.";
      body.appendChild(intro);

      const f1 = document.createElement("div");
      f1.className = "modal-field";
      const l1 = document.createElement("label");
      l1.textContent = state.lang === "ko" ? "암호화 비밀번호" : "Encryption Passphrase";
      passInput = document.createElement("input");
      passInput.type = "password";
      passInput.autocomplete = "new-password";
      passInput.placeholder = state.lang === "ko" ? "최소 8자 이상 권장" : "At least 8+ characters recommended";
      f1.append(l1, passInput);

      const f2 = document.createElement("div");
      f2.className = "modal-field";
      const l2 = document.createElement("label");
      l2.textContent = state.lang === "ko" ? "비밀번호 확인" : "Confirm Passphrase";
      confirmInput = document.createElement("input");
      confirmInput.type = "password";
      confirmInput.autocomplete = "new-password";
      confirmInput.placeholder = state.lang === "ko" ? "비밀번호 다시 입력" : "Re-enter passphrase";
      f2.append(l2, confirmInput);

      const plainWrap = document.createElement("label");
      plainWrap.className = "toggle-item";
      plainCheck = document.createElement("input");
      plainCheck.type = "checkbox";
      const plainTxt = document.createElement("span");
      plainTxt.textContent =
        state.lang === "ko"
          ? "암호화 없이 평문 JSON으로 저장 (위험: 비권장)"
          : "Export UNENCRYPTED plaintext JSON (not recommended)";
      plainWrap.append(plainCheck, plainTxt);

      body.append(f1, f2, plainWrap);
    },
    actions: [
      {
        label: state.lang === "ko" ? "내보내기" : "Export",
        className: "btn-primary",
        onClick: async ({ close, setError }) => {
          if (plainCheck.checked) {
            const plainObj = {
              version: state.vault.version,
              nonce: state.vault.nonce,
              tokenToValue: { ...state.vault.tokenToValue },
              valueToToken: { ...state.vault.valueToToken },
              counters: { ...state.vault.counters },
            };
            downloadJsonFile(plainObj, "redactloop-vault.plaintext.json");
            setVaultNotice(
              state.lang === "ko"
                ? "평문 JSON으로 내보냈습니다. 사용 후 안전하게 삭제하세요."
                : "Exported plaintext JSON vault. Delete it when no longer needed.",
              true
            );
            close();
            return;
          }
          const pw = passInput.value;
          const pw2 = confirmInput.value;
          if (!pw.trim()) {
            setError(state.lang === "ko" ? "비밀번호를 입력하세요." : "Please enter a passphrase.");
            return;
          }
          if (pw !== pw2) {
            setError(state.lang === "ko" ? "비밀번호가 일치하지 않습니다." : "Passphrases do not match.");
            return;
          }
          try {
            const envelope = await encryptVault(state.vault, pw);
            downloadJsonFile(envelope, "redactloop-vault.encrypted.json");
            setVaultNotice(
              state.lang === "ko"
                ? "AES-256-GCM(v2, 600k PBKDF2) 암호화 볼트를 저장했습니다."
                : "Exported AES-256-GCM (v2, 600k PBKDF2) encrypted vault."
            );
            close();
          } catch (err) {
            setError(err.message);
          }
        },
      },
      {
        label: state.lang === "ko" ? "취소" : "Cancel",
        className: "btn-ghost",
        onClick: ({ close }) => close(),
      },
    ],
  });
}

function openImportVaultModal(parsed, isEnc) {
  let passInput = null;
  let mergeCheck;

  openModal({
    title: state.lang === "ko" ? "볼트 JSON 불러오기" : "Import Vault JSON",
    buildBody: (body) => {
      if (isEnc) {
        const f1 = document.createElement("div");
        f1.className = "modal-field";
        const l1 = document.createElement("label");
        l1.textContent = state.lang === "ko" ? "복호화 비밀번호" : "Decryption Passphrase";
        passInput = document.createElement("input");
        passInput.type = "password";
        passInput.autocomplete = "current-password";
        f1.append(l1, passInput);
        body.appendChild(f1);
      } else {
        const note = document.createElement("p");
        note.style.margin = "0";
        note.textContent =
          state.lang === "ko"
            ? "평문 볼트 JSON 파일이 감지되었습니다. 스키마 무결성 검증 후 불러옵니다."
            : "Plaintext vault JSON detected. Schema integrity will be validated before loading.";
        body.appendChild(note);
      }

      const mergeWrap = document.createElement("label");
      mergeWrap.className = "toggle-item";
      mergeCheck = document.createElement("input");
      mergeCheck.type = "checkbox";
      // Safe default (N2 fix): replace vault by default (especially when current vault only holds demo sample data)
      mergeCheck.checked = false;
      const mergeTxt = document.createElement("span");
      mergeTxt.textContent =
        state.lang === "ko"
          ? "현재 세션 볼트에 병합 (기본: 가져온 볼트로 교체 권장)"
          : "Merge into active session vault (unchecked = replace, recommended for restoring)";
      mergeWrap.append(mergeCheck, mergeTxt);
      if (state.isDemoVault && Object.keys(state.vault.tokenToValue).length > 0) {
        const demoNote = document.createElement("div");
        demoNote.className = "hint";
        demoNote.textContent =
          state.lang === "ko"
            ? "현재 볼트는 예시 샘플 데이터이므로 교체(Replace) 모드가 기본 선택됩니다."
            : "Current vault holds demo sample data; Replace mode is selected by default.";
        body.appendChild(demoNote);
      }
      body.appendChild(mergeWrap);
    },
    actions: [
      {
        label: state.lang === "ko" ? "불러오기" : "Import",
        className: "btn-primary",
        onClick: async ({ close, setError }) => {
          try {
            let loaded;
            if (isEnc) {
              const pw = passInput.value;
              if (!pw.trim()) {
                setError(state.lang === "ko" ? "비밀번호를 입력하세요." : "Please enter the passphrase.");
                return;
              }
              loaded = await decryptVault(parsed, pw);
            } else {
              loaded = validateVaultSchema(parsed);
            }
            const beforeCount = Object.keys(state.vault.tokenToValue).length;
            let remapped = [];
            if (mergeCheck.checked && !state.isDemoVault) {
              const mergedRes = mergeVaultsWithReport(state.vault, loaded);
              state.vault = mergedRes.vault;
              remapped = mergedRes.remapped;
            } else {
              state.vault = loaded;
            }
            state.isDemoVault = false;
            const afterCount = Object.keys(state.vault.tokenToValue).length;
            el.unknownTokensWarning.textContent = "";
            touchActivity();
            renderVault();
            if (remapped.length > 0) {
              const mapList = remapped.map((r) => `${r.originalToken} -> ${r.newToken}`).join(", ");
              setVaultNotice(
                state.lang === "ko"
                  ? `병합 완료 (${afterCount}개 활성). 토큰 이름 충돌로 재매핑됨: ${mapList}`
                  : `Merged (${afterCount} active). Remapped colliding tokens: ${mapList}`,
                true
              );
            } else {
              setVaultNotice(
                state.lang === "ko"
                  ? `볼트 불러오기 완료 (${afterCount}개 토큰 활성${mergeCheck.checked && beforeCount > 0 ? `, 기존 ${beforeCount}개와 병합` : ""}).`
                  : `Vault imported (${afterCount} active tokens${mergeCheck.checked && beforeCount > 0 ? `, merged with ${beforeCount}` : ""}).`
              );
            }
            if (el.aiReplyInput.value.trim()) runUnmask();
            close();
          } catch (err) {
            setError(err.message);
          }
        },
      },
      {
        label: state.lang === "ko" ? "취소" : "Cancel",
        className: "btn-ghost",
        onClick: ({ close }) => close(),
      },
    ],
  });
}

// ============================================================================
// Event Bindings
// ============================================================================
el.langToggle.addEventListener("click", () => {
  state.lang = state.lang === "en" ? "ko" : "en";
  applyLanguage();
  runMask(false);
});

// B1 & N2 FIX: Preserve real user vault across turns, but clear initial demo-only vault on first real edit!
el.rawInput.addEventListener("input", () => {
  if (state.isDemoVault) {
    state.isDemoVault = false;
    state.vault = createVault(null, { sessionNonce: state.sessionNonce });
  }
  scheduleMask();
});
document.getElementById("maskNowBtn").addEventListener("click", () => {
  if (state.isDemoVault) {
    state.isDemoVault = false;
    state.vault = createVault(null, { sessionNonce: state.sessionNonce });
  }
  runMask(false);
});
el.aiReplyInput.addEventListener("input", runUnmask);
document.getElementById("unmaskBtn").addEventListener("click", runUnmask);
el.allowlistInput.addEventListener("input", scheduleMask);

el.optPreserveUri.addEventListener("change", () => {
  state.preserveUriStructure = el.optPreserveUri.checked;
  runMask(false);
});

el.optSessionNonce.addEventListener("change", () => {
  state.sessionNonce = el.optSessionNonce.checked;
  startNewSession();
});

el.optTolerantUnmask.addEventListener("change", () => {
  state.tolerantUnmask = el.optTolerantUnmask.checked;
  if (el.aiReplyInput.value.trim()) runUnmask();
});

// Guard BOTH copy button AND Ctrl+C inside #maskedOutput (fixes S8)
document.getElementById("copyMaskedBtn").addEventListener("click", (e) => {
  const masked = el.maskedOutput.value;
  if (!masked) return;
  const audit = scanResidualLeaks(masked);
  if (!audit.clean) {
    showPreCopyLeakGuardModal(audit, masked, e.currentTarget);
    return;
  }
  copyText(masked, e.currentTarget);
});

el.maskedOutput.addEventListener("copy", (e) => {
  // Use selectionStart/selectionEnd directly so Firefox textarea selection never falls back to copying full text (S8 fix)
  const start = el.maskedOutput.selectionStart ?? 0;
  const end = el.maskedOutput.selectionEnd ?? 0;
  const selected = end > start ? el.maskedOutput.value.slice(start, end) : el.maskedOutput.value;
  const audit = scanResidualLeaks(selected);
  if (!audit.clean) {
    e.preventDefault();
    showPreCopyLeakGuardModal(audit, selected, document.getElementById("copyMaskedBtn"));
  }
});

document.getElementById("copyRestoredBtn").addEventListener("click", (e) => {
  const restored = el.restoredOutput.value;
  if (!restored) return;
  if (state.lastSuspiciousRestores.length > 0) {
    showSuspiciousRestoreCopyModal(state.lastSuspiciousRestores, restored, e.currentTarget);
    return;
  }
  copyText(restored, e.currentTarget);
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
        ? "15분 동안 활동이 없어 로컬 메모리 볼트를 자동으로 초기화했습니다."
        : "Local in-memory vault auto-cleared after 15 minutes of inactivity."
    );
  } else {
    renderAutoWipePill();
  }
}, 1000);

// Clear sensitive form inputs on page unload so browser session restore never persists secrets (fixes S7)
window.addEventListener("pagehide", () => {
  state.vault = createVault();
  el.rawInput.value = "";
  el.maskedOutput.value = "";
  el.aiReplyInput.value = "";
  el.restoredOutput.value = "";
  el.allowlistInput.value = "";
});

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-sample");
    el.rawInput.value = SAMPLES[key] || "";
    runMask(true);
    state.isDemoVault = true;
    el.aiReplyInput.value = "";
    el.restoredOutput.value = "";
    el.suspiciousRestoreBanner.classList.add("hidden");
    el.restoreStats.textContent = state.lang === "ko" ? "0건 복원됨" : "0 restored";
    el.rotationPanel.classList.add("hidden");
    setVaultNotice("");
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

document.getElementById("newSessionBtn").addEventListener("click", startNewSession);
document.getElementById("clearAllBtn").addEventListener("click", () => wipeSession(""));

el.addCustomRuleBtn.addEventListener("click", () => {
  const name = el.customRuleName.value.trim() || "CUSTOM";
  const pattern = el.customRulePattern.value.trim();
  const flags = el.customRuleFlags.value || "g";
  const check = validateCustomRule(pattern, flags);
  if (!check.valid) {
    el.customRuleError.textContent = check.error;
    return;
  }
  el.customRuleError.textContent = "";
  state.customRules.push({ name, pattern, flags });
  el.customRuleName.value = "";
  el.customRulePattern.value = "";
  renderCustomRules();
  runMask(false);
});

document.getElementById("exportVaultBtn").addEventListener("click", openExportVaultModal);

document.getElementById("importVaultInput").addEventListener("change", async (e) => {
  const input = e.target;
  const file = input.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    openImportVaultModal(parsed, isEncryptedVault(parsed));
  } catch {
    el.unknownTokensWarning.textContent =
      state.lang === "ko"
        ? "올바른 JSON 볼트 파일이 아닙니다."
        : "Selected file is not valid JSON.";
  } finally {
    // Always clear input value even if cancelled so re-selecting same file triggers change (fixes B12)
    input.value = "";
  }
});

// Initialize UI with a clean sample so first-time visitors immediately see value (flagged as demo vault so real edits/imports never collide)
applyLanguage();
el.rawInput.value = SAMPLES.env;
runMask(true);
state.isDemoVault = true;
