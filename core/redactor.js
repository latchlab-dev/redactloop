/**
 * RedactLoop Core Engine v1.0.0
 * 100% client-side / local deterministic reversible secret & PII redactor.
 * Zero dependencies. Safe for browser ES modules, Node.js, and Chrome Extensions.
 */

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
    regex: /\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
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
      // Avoid matching long pure timestamps or non-card IDs unless grouped or 15-16 standard card prefixes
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
 *
 * @param {string} input
 * @param {object} [options]
 * @param {Record<string, boolean>} [options.enabledCategories]
 * @param {Array<{name: string, pattern: string, flags?: string}>} [options.customRules]
 * @param {object} [options.vault] Existing vault to maintain consistent tokens across turns
 * @param {string[]} [options.allowlist] Exact strings to never mask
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

  // Sort by start ASC, then priority ASC, then span length DESC
  candidates.sort((a, b) => a.start - b.start || a.priority - b.priority || (b.end - b.start) - (a.end - a.start));

  // Filter non-overlapping spans
  const accepted = [];
  let cursor = 0;
  for (const cand of candidates) {
    if (cand.start < cursor) continue;
    accepted.push(cand);
    cursor = cand.end;
  }

  // Build masked output and populate vault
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

const RESIDUAL_PREFIX_CHECKS = [
  { label: "sk-ant-", regex: /\bsk-ant-[a-zA-Z0-9_-]{6,}/g },
  { label: "sk-", regex: /\bsk-(?:proj-|svcacct-|live_|test_)?[a-zA-Z0-9_-]{12,}/g },
  { label: "AKIA/ASIA", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{10,}/g },
  { label: "ghp_/github_pat_", regex: /\b(?:ghp_|github_pat_|gho_|ghu_|ghs_)[A-Za-z0-9_]{10,}/g },
  { label: "AIza", regex: /\bAIza[0-9A-Za-z_-]{15,}/g },
  { label: "eyJ (JWT)", regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}/g },
  { label: "PEM PRIVATE KEY", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { label: "xox*- (Slack)", regex: /\bxox[baprs]-[0-9A-Za-z-]{8,}/g },
  { label: "DB URI credentials", regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^\s'"`<>]+:[^\s'"`<>]+@/gi },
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
      hits.push({ label: check.label, count: matches.length });
    }
  }
  return {
    clean: hits.length === 0,
    totalHits: hits.reduce((acc, h) => acc + h.count, 0),
    hits,
  };
}
