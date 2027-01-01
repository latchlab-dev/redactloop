/**
 * RedactLoop Core Engine v1.2.0
 * 100% client-side / local deterministic reversible secret & PII redactor.
 * Zero dependencies. Safe for browser ES modules, Node.js 20+, and Chrome Extensions.
 */

export const REDACTLOOP_VERSION = "1.2.0";

export const RULE_CATEGORIES = [
  { id: "private_key", label: "Private Keys (PEM)", labelKo: "개인키 (PEM 블록)", defaultEnabled: true },
  { id: "ai_key", label: "AI API Keys (OpenAI / Anthropic / Gemini)", labelKo: "AI API 키 (OpenAI/Anthropic/Gemini)", defaultEnabled: true },
  { id: "cloud_key", label: "Cloud & VCS Keys (AWS / GitHub / Stripe / Slack)", labelKo: "클라우드/서비스 키 (AWS/GitHub/Stripe/Slack)", defaultEnabled: true },
  { id: "jwt_auth", label: "JWT & Auth Bearer Tokens", labelKo: "JWT 및 인증 토큰", defaultEnabled: true },
  { id: "db_uri", label: "Database & Secret URIs", labelKo: "DB 접속 주소 (비밀번호 포함)", defaultEnabled: true },
  { id: "env_secret", label: ".env / Config Secret Values", labelKo: ".env / 설정 파일 비밀값", defaultEnabled: true },
  { id: "email", label: "Email Addresses", labelKo: "이메일 주소", defaultEnabled: true },
  { id: "credit_card", label: "Credit Card Numbers (Luhn-verified)", labelKo: "신용카드 번호 (Luhn 검증)", defaultEnabled: true },
  { id: "kr_pii", label: "Korean PII (Phone / RRN)", labelKo: "한국 개인정보 (휴대폰 / 주민등록번호)", defaultEnabled: true },
  { id: "ipv4", label: "IPv4 Addresses (Non-loopback)", labelKo: "IPv4 주소 (로컬 제외)", defaultEnabled: true },
  { id: "phone_intl", label: "International Phone Numbers", labelKo: "해외 전화번호", defaultEnabled: false },
];

export function isValidLuhn(raw) {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function isValidKoreanRRN(raw) {
  const digits = raw.replace(/\D/g, "");
  if (digits.length !== 13) return false;
  const month = Number(digits.slice(2, 4));
  const day = Number(digits.slice(4, 6));
  const gender = Number(digits[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (gender < 1 || gender > 8) return false;
  return true;
}

export function isValidNonLocalIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  if (ip === "127.0.0.1" || ip === "0.0.0.0" || ip === "255.255.255.255") return false;
  return true;
}

/**
 * Built-in high-precision detection rules.
 * Ordered from most specific/multi-line to generic so overlaps prefer accurate labels.
 */
const BUILTIN_RULES = [
  {
    id: "pem_private_key",
    category: "private_key",
    tokenPrefix: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    id: "anthropic_key",
    category: "ai_key",
    tokenPrefix: "ANTHROPIC_KEY",
    regex: /\bsk-ant-[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    id: "openai_key",
    category: "ai_key",
    tokenPrefix: "OPENAI_KEY",
    regex: /\bsk-(?:proj-|svcacct-)?[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    id: "google_api_key",
    category: "ai_key",
    tokenPrefix: "GOOGLE_API_KEY",
    regex: /\bAIza[0-9A-Za-z_-]{30,45}\b/g,
  },
  {
    id: "aws_access_key",
    category: "cloud_key",
    tokenPrefix: "AWS_KEY",
    regex: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "github_token",
    category: "cloud_key",
    tokenPrefix: "GITHUB_TOKEN",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    id: "stripe_key",
    category: "cloud_key",
    tokenPrefix: "STRIPE_KEY",
    regex: /\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b|\bwhsec_[0-9a-zA-Z]{16,}\b/g,
  },
  {
    id: "slack_token",
    category: "cloud_key",
    tokenPrefix: "SLACK_TOKEN",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    id: "db_connection_uri",
    category: "db_uri",
    tokenPrefix: "DB_URI",
    regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|redis|rediss|amqp|mssql):\/\/[^\s'"`<>]+:[^\s'"`<>]+@[^\s'"`<>]+/gi,
  },
  {
    id: "jwt_token",
    category: "jwt_auth",
    tokenPrefix: "JWT_TOKEN",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: "bearer_header",
    category: "jwt_auth",
    tokenPrefix: "AUTH_TOKEN",
    regex: /(?<=\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{16,}/g,
  },
  {
    id: "env_assignment",
    category: "env_secret",
    tokenPrefix: "ENV_SECRET",
    // Matches VALUE in lines like SECRET_KEY="abc..." or DB_PASSWORD=xyz while keeping the key name intact!
    regex: /(?<=^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PASSWORD|PWD|CREDENTIAL|WEBHOOK|PRIVATE|APIKEY|AUTH)[A-Z0-9_]*[ \t]*[:=][ \t]*["']?)([^\s"'#`]{6,})(?=["']?[ \t]*(?:#.*)?$)/gm,
    validate: (val) => !/^\{\{[A-Z0-9_]+\}\}$/.test(val) && !/^(true|false|null|none|undefined|localhost)$/i.test(val),
  },
  {
    id: "email",
    category: "email",
    tokenPrefix: "EMAIL",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    id: "kr_rrn",
    category: "kr_pii",
    tokenPrefix: "KR_RRN",
    regex: /\b\d{6}-[1-8]\d{6}\b/g,
    validate: isValidKoreanRRN,
  },
  {
    id: "kr_phone",
    category: "kr_pii",
    tokenPrefix: "KR_PHONE",
    regex: /\b01[016789][-\s]?\d{3,4}[-\s]?\d{4}\b/g,
  },
  {
    id: "credit_card",
    category: "credit_card",
    tokenPrefix: "CARD_NUM",
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    validate: (val) => {
      if (!/[\d]/.test(val)) return false;
      const digits = val.replace(/\D/g, "");
      if (digits.length < 13 || digits.length > 19) return false;
      if (!/^(?:4|5[1-5]|2[2-7]|3[47]|6(?:011|5))/.test(digits)) return false;
      return isValidLuhn(val);
    },
  },
  {
    id: "ipv4",
    category: "ipv4",
    tokenPrefix: "IP_ADDR",
    regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    validate: isValidNonLocalIPv4,
  },
  {
    id: "intl_phone",
    category: "phone_intl",
    tokenPrefix: "PHONE",
    regex: /\+\d{1,3}[-\s]?\(?\d{2,4}\)?[-\s]?\d{3,4}[-\s]?\d{3,4}\b/g,
  },
];

export function createVault(existingVault = null) {
  if (existingVault && existingVault.tokenToValue && existingVault.valueToToken) {
    return {
      version: 1,
      tokenToValue: { ...existingVault.tokenToValue },
      valueToToken: { ...existingVault.valueToToken },
      counters: { ...(existingVault.counters || {}) },
    };
  }
  return {
    version: 1,
    tokenToValue: {},
    valueToToken: {},
    counters: {},
  };
}

export function getDefaultEnabledCategories() {
  const map = {};
  for (const cat of RULE_CATEGORIES) {
    map[cat.id] = cat.defaultEnabled;
  }
  return map;
}

/**
 * Mask secrets & PII deterministically with reversible tokens like {{OPENAI_KEY_1}}.
 */
export function maskText(input, options = {}) {
  const text = String(input ?? "");
  const enabledCategories = { ...getDefaultEnabledCategories(), ...(options.enabledCategories || {}) };
  const vault = createVault(options.vault);
  const allowlistSet = new Set((options.allowlist || []).map((s) => String(s).trim()).filter(Boolean));
  const customRules = Array.isArray(options.customRules) ? options.customRules : [];

  const activeRules = BUILTIN_RULES.filter((r) => enabledCategories[r.category]);

  for (const cr of customRules) {
    if (!cr || !cr.pattern) continue;
    try {
      const safePrefix = String(cr.name || "CUSTOM")
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, "_")
        .replace(/^_+|_+$/g, "") || "CUSTOM";
      const flags = cr.flags && cr.flags.includes("g") ? cr.flags : `${cr.flags || ""}g`;
      activeRules.push({
        id: `custom_${safePrefix}`,
        category: "custom",
        tokenPrefix: safePrefix,
        regex: new RegExp(cr.pattern, flags),
      });
    } catch {
      // Skip invalid user regex gracefully; callers may validate separately.
    }
  }

  // Collect candidate spans with rule priority (earlier rule wins on overlap; longer span wins ties)
  const candidates = [];
  activeRules.forEach((rule, priority) => {
    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    let match;
    while ((match = regex.exec(text)) !== null) {
      const rawValue = match[1] !== undefined && rule.id === "env_assignment" ? match[1] : match[0];
      if (!rawValue) {
        if (regex.lastIndex === match.index) regex.lastIndex++;
        continue;
      }
      const start = match.index + match[0].indexOf(rawValue);
      const end = start + rawValue.length;

      if (allowlistSet.has(rawValue)) continue;
      if (/^\{\{[A-Z0-9_]+_\d+\}\}$/.test(rawValue)) continue;
      if (rule.validate && !rule.validate(rawValue)) continue;

      candidates.push({
        start,
        end,
        value: rawValue,
        ruleId: rule.id,
        category: rule.category,
        tokenPrefix: rule.tokenPrefix,
        priority,
      });
    }
  });

  candidates.sort((a, b) => a.start - b.start || a.priority - b.priority || (b.end - b.start) - (a.end - a.start));

  const accepted = [];
  let cursor = 0;
  for (const cand of candidates) {
    if (cand.start < cursor) continue;
    accepted.push(cand);
    cursor = cand.end;
  }

  let result = "";
  let lastIndex = 0;
  const categoryCounts = {};
  const findings = [];

  for (const item of accepted) {
    result += text.slice(lastIndex, item.start);
    let token = vault.valueToToken[item.value];
    if (!token) {
      const nextNum = (vault.counters[item.tokenPrefix] || 0) + 1;
      vault.counters[item.tokenPrefix] = nextNum;
      token = `{{${item.tokenPrefix}_${nextNum}}}`;
      vault.valueToToken[item.value] = token;
      vault.tokenToValue[token] = item.value;
    }
    result += token;
    lastIndex = item.end;
    categoryCounts[item.category] = (categoryCounts[item.category] || 0) + 1;
    findings.push({
      token,
      category: item.category,
      ruleId: item.ruleId,
      preview: redactPreview(item.value),
      length: item.value.length,
    });
  }
  result += text.slice(lastIndex);

  return {
    maskedText: result,
    vault,
    findings,
    stats: {
      totalReplacements: accepted.length,
      uniqueSecrets: Object.keys(vault.tokenToValue).length,
      byCategory: categoryCounts,
    },
  };
}

/**
 * Restore masked placeholders like {{OPENAI_KEY_1}} back to their real values.
 */
export function unmaskText(maskedInput, vault) {
  const text = String(maskedInput ?? "");
  const tokenMap = (vault && vault.tokenToValue) || {};
  let restoredCount = 0;
  const unknownTokens = new Set();

  const restoredText = text.replace(/\{\{[A-Z0-9_]+_\d+\}\}/g, (token) => {
    if (Object.prototype.hasOwnProperty.call(tokenMap, token)) {
      restoredCount++;
      return tokenMap[token];
    }
    unknownTokens.add(token);
    return token;
  });

  return {
    restoredText,
    restoredCount,
    unknownTokens: Array.from(unknownTokens),
  };
}

export function redactPreview(value) {
  const s = String(value);
  if (s.length <= 6) return "•".repeat(s.length);
  return `${s.slice(0, 3)}•••${s.slice(-3)}`;
}

export function validateCustomRule(pattern, flags = "g") {
  if (!pattern || !String(pattern).trim()) {
    return { valid: false, error: "Pattern cannot be empty." };
  }
  try {
    new RegExp(pattern, flags);
    return { valid: true, error: null };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

export const ROTATION_PLAYBOOKS = {
  anthropic_key: {
    provider: "Anthropic",
    severity: "critical",
    action: "Revoke the exposed Anthropic API key, issue a replacement key, and review recent usage logs.",
    actionKo: "노출된 Anthropic API 키를 즉시 폐기하고 새 키를 발급한 뒤 최근 사용 로그를 점검하세요.",
    revokeUrl: "https://console.anthropic.com/settings/keys",
  },
  openai_key: {
    provider: "OpenAI",
    severity: "critical",
    action: "Delete the exposed OpenAI API key in API Keys settings, generate a new key, and audit billing usage.",
    actionKo: "OpenAI API Keys 설정에서 노출된 키를 즉시 삭제·재발급하고 과금 사용량을 점검하세요.",
    revokeUrl: "https://platform.openai.com/api-keys",
  },
  google_api_key: {
    provider: "Google Cloud / Gemini",
    severity: "high",
    action: "Regenerate or delete the exposed Google/Gemini API key and restrict key scopes/referrers.",
    actionKo: "노출된 Google/Gemini API 키를 재발급·삭제하고 허용 도메인/API 범위를 제한하세요.",
    revokeUrl: "https://console.cloud.google.com/apis/credentials",
  },
  aws_access_key: {
    provider: "AWS IAM",
    severity: "critical",
    action: "Deactivate and delete the IAM access key immediately, rotate credentials, and inspect CloudTrail.",
    actionKo: "IAM 액세스 키를 즉시 비활성화·삭제하고 새 키로 교체한 뒤 CloudTrail 로그를 확인하세요.",
    revokeUrl: "https://console.aws.amazon.com/iam/",
  },
  github_token: {
    provider: "GitHub",
    severity: "critical",
    action: "Revoke the exposed Personal Access Token / OAuth token and inspect repository audit logs.",
    actionKo: "노출된 GitHub PAT/OAuth 토큰을 즉시 폐기하고 저장소 감사 로그를 확인하세요.",
    revokeUrl: "https://github.com/settings/tokens",
  },
  stripe_key: {
    provider: "Stripe",
    severity: "critical",
    action: "Roll the exposed Stripe API key or webhook signing secret immediately in the Stripe Dashboard.",
    actionKo: "Stripe 대시보드에서 노출된 API 키 또는 웹훅 시크릿을 즉시 롤링(교체)하세요.",
    revokeUrl: "https://dashboard.stripe.com/apikeys",
  },
  slack_token: {
    provider: "Slack",
    severity: "high",
    action: "Revoke and reinstall/regenerate the Slack bot/user token in Slack App settings.",
    actionKo: "Slack 앱 설정에서 노출된 봇/사용자 토큰을 폐기하고 재발급하세요.",
    revokeUrl: "https://api.slack.com/apps",
  },
  db_connection_uri: {
    provider: "Database Credentials",
    severity: "critical",
    action: "Rotate the database user password immediately, update deployed secrets, and check DB access logs.",
    actionKo: "DB 계정 비밀번호를 즉시 변경하고 배포 환경변수를 갱신한 뒤 접속 로그를 확인하세요.",
    revokeUrl: null,
  },
  pem_private_key: {
    provider: "Private Key (SSH / TLS / Signing)",
    severity: "critical",
    action: "Revoke the compromised certificate or remove the public key from authorized_keys, then generate a fresh keypair.",
    actionKo: "노출된 인증서를 폐기하거나 authorized_keys에서 공개키를 제거한 뒤 새 키쌍을 생성하세요.",
    revokeUrl: null,
  },
  jwt_token: {
    provider: "JWT / Session Token",
    severity: "high",
    action: "Invalidate the active session or rotate the JWT signing secret if the token grants privileged/long-lived access.",
    actionKo: "해당 세션을 즉시 만료시키고 장기/관리자 권한 토큰이라면 JWT 서명 키 교체를 검토하세요.",
    revokeUrl: null,
  },
  bearer_header: {
    provider: "HTTP Auth / Bearer Token",
    severity: "high",
    action: "Revoke the exposed Bearer/Basic credential in the upstream service and reissue a new token.",
    actionKo: "노출된 Bearer/Basic 인증 토큰을 해당 서비스에서 폐기하고 재발급하세요.",
    revokeUrl: null,
  },
  env_assignment: {
    provider: "Application .env Secret",
    severity: "high",
    action: "Rotate the exposed secret value in your secret manager/hosting provider and redeploy.",
    actionKo: "시크릿 매니저/호스팅 환경에서 노출된 비밀값을 교체하고 재배포하세요.",
    revokeUrl: null,
  },
};

const RESIDUAL_PREFIX_CHECKS = [
  { id: "anthropic_key", label: "sk-ant-", regex: /\bsk-ant-[a-zA-Z0-9_-]{6,}/g },
  { id: "stripe_key", label: "sk_live_/rk_live_/whsec_", regex: /\b(?:(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{8,}|whsec_[0-9a-zA-Z]{8,})/g },
  { id: "openai_key", label: "sk-", regex: /\bsk-(?:proj-|svcacct-)?[a-zA-Z0-9_-]{12,}/g },
  { id: "aws_access_key", label: "AKIA/ASIA", regex: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{10,}/g },
  { id: "github_token", label: "ghp_/github_pat_", regex: /\b(?:ghp_|github_pat_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{10,}/g },
  { id: "google_api_key", label: "AIza", regex: /\bAIza[0-9A-Za-z_-]{15,}/g },
  { id: "jwt_token", label: "eyJ (JWT)", regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}/g },
  { id: "pem_private_key", label: "PEM PRIVATE KEY", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { id: "slack_token", label: "xox*- (Slack)", regex: /\bxox[baprs]-[0-9A-Za-z-]{8,}/g },
  { id: "db_connection_uri", label: "DB URI credentials", regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|redis|rediss|amqp|mssql):\/\/[^\s'"`<>]+:[^\s'"`<>]+@/gi },
];

/**
 * Second-layer literal-prefix audit over the final text about to be sent to an LLM.
 * Catches secrets that may have survived disabled categories or malformed copy-paste.
 */
export function scanResidualLeaks(text) {
  const input = String(text ?? "");
  const hits = [];
  for (const check of RESIDUAL_PREFIX_CHECKS) {
    const matches = input.match(check.regex);
    if (matches && matches.length > 0) {
      const playbook = ROTATION_PLAYBOOKS[check.id] || null;
      hits.push({
        id: check.id,
        label: check.label,
        count: matches.length,
        provider: playbook?.provider || check.label,
        severity: playbook?.severity || "high",
        action: playbook?.action || "Rotate this credential immediately.",
        actionKo: playbook?.actionKo || "해당 인증 정보를 즉시 재발급(로테이션)하세요.",
        revokeUrl: playbook?.revokeUrl || null,
      });
    }
  }
  return {
    clean: hits.length === 0,
    totalHits: hits.reduce((acc, h) => acc + h.count, 0),
    hits,
  };
}

/**
 * Build a secret-free Rotation Incident Ticket (structured items + Markdown)
 * from either a raw text snippet, maskText() findings, or scanResidualLeaks() hits.
 * NEVER includes raw secret values in the generated output.
 */
export function buildRotationTicket(input = {}, opts = {}) {
  const lang = opts.lang === "ko" ? "ko" : "en";
  const timestamp = opts.timestamp || new Date().toISOString();
  const byId = new Map();

  const addItem = (id, count = 1, tokenLabel = null) => {
    const playbook = ROTATION_PLAYBOOKS[id];
    if (!playbook) return;
    if (!byId.has(id)) {
      byId.set(id, {
        id,
        provider: playbook.provider,
        severity: playbook.severity,
        count: 0,
        tokens: new Set(),
        action: playbook.action,
        actionKo: playbook.actionKo,
        revokeUrl: playbook.revokeUrl,
      });
    }
    const entry = byId.get(id);
    entry.count += count;
    if (tokenLabel) entry.tokens.add(tokenLabel);
  };

  if (typeof input === "string") {
    const masked = maskText(input);
    for (const f of masked.findings) addItem(f.ruleId, 1, f.token);
    const residual = scanResidualLeaks(input);
    for (const h of residual.hits) {
      if (!byId.has(h.id)) addItem(h.id, h.count, h.label);
    }
  } else {
    if (Array.isArray(input.hits)) {
      for (const h of input.hits) addItem(h.id, h.count || 1, h.label);
    }
    if (Array.isArray(input.findings)) {
      for (const f of input.findings) addItem(f.ruleId, 1, f.token);
    }
  }

  const items = Array.from(byId.values()).map((entry) => ({
    id: entry.id,
    provider: entry.provider,
    severity: entry.severity,
    count: entry.count,
    tokens: Array.from(entry.tokens),
    action: entry.action,
    actionKo: entry.actionKo,
    revokeUrl: entry.revokeUrl,
  }));

  const severityOrder = { critical: 0, high: 1, medium: 2 };
  items.sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9));

  const lines =
    lang === "ko"
      ? [
          `# 시크릿 키 로테이션 티켓 (RedactLoop v${REDACTLOOP_VERSION})`,
          `- 생성 시각: ${timestamp}`,
          `- 상태: 외부 프롬프트/채팅에 키가 이미 전송되었다면 마스킹으로 되돌릴 수 없으므로 즉시 재발급(Rotation)이 필요합니다.`,
          `- 보안 안내: 이 티켓에는 원본 시크릿 값이 포함되지 않았습니다.`,
          "",
          "## 교체 체크리스트",
        ]
      : [
          `# Secret Rotation Incident Ticket (RedactLoop v${REDACTLOOP_VERSION})`,
          `- Generated: ${timestamp}`,
          `- Rule: Once a live secret leaves your machine (e.g., pasted into an external LLM prompt), redaction cannot undo exposure — treat it as a rotation ticket.`,
          `- Safe to file: Contains zero raw secret values.`,
          "",
          "## Rotation Checklist",
        ];

  if (items.length === 0) {
    lines.push(
      lang === "ko"
        ? "- [ ] 회전 대상 자격증명 패턴이 감지되지 않았습니다. (수동으로 추가 노출 여부만 확인하세요.)"
        : "- [ ] No rotatable credential patterns detected (verify manually if custom secrets were sent)."
    );
  } else {
    for (const item of items) {
      const actionText = lang === "ko" ? item.actionKo : item.action;
      const refs = item.tokens.length ? ` (${item.tokens.join(", ")})` : "";
      const urlSuffix = item.revokeUrl ? ` — ${item.revokeUrl}` : "";
      lines.push(
        `- [ ] **[${item.severity.toUpperCase()}] ${item.provider}** ×${item.count}${refs}: ${actionText}${urlSuffix}`
      );
    }
    lines.push(
      lang === "ko"
        ? "- [ ] 교체 완료 후 로컬 볼트(`redactloop wipe` 또는 브라우저 초기화)를 삭제했습니다."
        : "- [ ] After rotating credentials, wiped any exported local vault (`redactloop wipe` or browser vault clear)."
    );
  }

  return {
    timestamp,
    totalItems: items.length,
    items,
    markdown: lines.join("\n"),
  };
}

// ============================================================================
// Zero-Dependency Vault Encryption (Web Crypto PBKDF2-SHA256 + AES-256-GCM)
// Works identically in modern browsers and Node.js 20+ (globalThis.crypto.subtle)
// ============================================================================

export const ENCRYPTED_VAULT_FORMAT = "redactloop-encrypted-vault-v1";
const VAULT_KDF_ITERATIONS = 120000;

function getSubtleCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is unavailable in this environment.");
  }
  return c;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  bytes.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveVaultAesKey(passphrase, salt) {
  const c = getSubtleCrypto();
  const enc = new TextEncoder();
  const baseKey = await c.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return c.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: VAULT_KDF_ITERATIONS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export function isEncryptedVault(obj) {
  return Boolean(
    obj &&
      typeof obj === "object" &&
      obj.format === ENCRYPTED_VAULT_FORMAT &&
      typeof obj.salt === "string" &&
      typeof obj.iv === "string" &&
      typeof obj.ciphertext === "string"
  );
}

/**
 * Encrypt a RedactLoop vault object with PBKDF2-SHA256 + AES-256-GCM.
 */
export async function encryptVault(vault, passphrase) {
  const pass = String(passphrase ?? "");
  if (!pass.trim()) {
    throw new Error("Passphrase is required to encrypt vault.");
  }
  const c = getSubtleCrypto();
  const salt = c.getRandomValues(new Uint8Array(16));
  const iv = c.getRandomValues(new Uint8Array(12));
  const key = await deriveVaultAesKey(pass, salt);
  const plaintext = new TextEncoder().encode(JSON.stringify(createVault(vault)));
  const cipherBuf = await c.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return {
    format: ENCRYPTED_VAULT_FORMAT,
    kdf: `PBKDF2-SHA256-${VAULT_KDF_ITERATIONS}`,
    cipher: "AES-256-GCM",
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
  };
}

/**
 * Decrypt an encrypted RedactLoop vault envelope back into a clean vault object.
 */
export async function decryptVault(envelope, passphrase) {
  if (!isEncryptedVault(envelope)) {
    throw new Error("Invalid encrypted vault format.");
  }
  const pass = String(passphrase ?? "");
  if (!pass.trim()) {
    throw new Error("Passphrase is required to decrypt vault.");
  }
  const c = getSubtleCrypto();
  const key = await deriveVaultAesKey(pass, base64ToBytes(envelope.salt));
  const plainBuf = await c.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(envelope.iv) },
    key,
    base64ToBytes(envelope.ciphertext)
  );
  const parsed = JSON.parse(new TextDecoder().decode(plainBuf));
  return createVault(parsed);
}
