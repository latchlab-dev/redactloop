/**
 * RedactLoop Core Engine v1.3.0
 * 100% client-side / local deterministic reversible secret & PII redactor.
 * Zero dependencies. Safe for browser ES modules, Node.js 20+, and Chrome Extensions.
 */

export const REDACTLOOP_VERSION = "1.3.0";

export const RULE_CATEGORIES = [
  { id: "private_key", label: "Private Keys (PEM / PGP / PuTTY / age)", labelKo: "개인키 (PEM / PGP / PuTTY / age)", defaultEnabled: true, isSecret: true },
  { id: "ai_key", label: "AI API Keys (OpenAI / Anthropic / Gemini / HF / Groq / xAI)", labelKo: "AI API 키 (OpenAI/Anthropic/Gemini/HF/Groq/xAI)", defaultEnabled: true, isSecret: true },
  { id: "cloud_key", label: "Cloud, VCS & SaaS Keys (AWS / GitHub / Stripe / Slack / Toss)", labelKo: "클라우드·서비스 키 (AWS/GitHub/Stripe/Slack/토스)", defaultEnabled: true, isSecret: true },
  { id: "jwt_auth", label: "JWT, HTTP Auth, Cookies & URL Secrets", labelKo: "JWT·HTTP 인증·쿠키·URL 비밀값", defaultEnabled: true, isSecret: true },
  { id: "db_uri", label: "Database & Auth URIs (incl. empty-user Redis)", labelKo: "DB 및 인증 URI (비밀번호 포함)", defaultEnabled: true, isSecret: true },
  { id: "env_secret", label: ".env / YAML / JSON / Code Secret Values", labelKo: ".env / YAML / JSON / 코드 비밀값", defaultEnabled: true, isSecret: true },
  { id: "email", label: "Email Addresses", labelKo: "이메일 주소", defaultEnabled: true, isSecret: false },
  { id: "credit_card", label: "Credit Card Numbers (Luhn-verified)", labelKo: "신용카드 번호 (Luhn 검증)", defaultEnabled: true, isSecret: false },
  { id: "kr_pii", label: "Korean PII (Phone / +82 / RRN)", labelKo: "한국 개인정보 (휴대폰 / +82 / 주민등록번호)", defaultEnabled: true, isSecret: false },
  { id: "ipv4", label: "IPv4 Addresses (Non-loopback)", labelKo: "IPv4 주소 (로컬 제외)", defaultEnabled: true, isSecret: false },
  { id: "phone_intl", label: "International Phone Numbers", labelKo: "해외 전화번호", defaultEnabled: false, isSecret: false },
];

export const SECRET_ONLY_CATEGORIES = Object.freeze(
  RULE_CATEGORIES.reduce((acc, cat) => {
    acc[cat.id] = Boolean(cat.isSecret);
    return acc;
  }, Object.create(null))
);

const DANGEROUS_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const TOKEN_EXACT_RE = /^\{\{[A-Z0-9_]+_\d+(?:_[0-9a-f]{4,8})?\}\}$/;
const TOKEN_GLOBAL_RE = /\{\{[A-Z0-9_]+_\d+(?:_[0-9a-f]{4,8})?\}\}/g;
const TOKEN_TOLERANT_RE = /(?:\\?\{\\?\{)[ \t]*([A-Za-z0-9_\\]+?)[ \t]*(?:\\?\}\\?\})/g;

export function isValidLuhn(raw) {
  const digits = String(raw).replace(/\D/g, "");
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

function isValidCardBin(digits) {
  // Visa (4), Mastercard (51-55, 2221-2720), Amex (34, 37), Discover (6011, 65),
  // JCB (35), Diners (300-305, 36, 38), UnionPay (62), Korean domestic (9xxx, 16 digits)
  if (/^(?:4|5[1-5]|2(?:2[2-9]|[3-6]\d|7[01]|720)|3[47]|6(?:011|5|2)|35|36|38|30[0-5])/.test(digits)) {
    return true;
  }
  if (/^9\d{15}$/.test(digits)) return true;
  return false;
}

function isValidCalendarDate(yy, mm, dd, gender) {
  if (mm < 1 || mm > 12 || dd < 1 || dd > 31) return false;
  let century = 1900;
  if (gender === 3 || gender === 4 || gender === 7 || gender === 8) century = 2000;
  else if (gender === 9 || gender === 0) century = 1800;
  const year = century + yy;
  const maxDay = new Date(year, mm, 0).getDate();
  return dd <= maxDay;
}

function hasValidLegacyRrnChecksum(digits) {
  const weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
  let sum = 0;
  for (let i = 0; i < 12; i++) {
    sum += Number(digits[i]) * weights[i];
  }
  const expected = (11 - (sum % 11)) % 10;
  return expected === Number(digits[12]);
}

export function isValidKoreanRRN(raw, opts = {}) {
  const str = String(raw);
  const digits = str.replace(/\D/g, "");
  if (digits.length !== 13) return false;
  const yy = Number(digits.slice(0, 2));
  const month = Number(digits.slice(2, 4));
  const day = Number(digits.slice(4, 6));
  const gender = Number(digits[6]);
  if (gender < 1 || gender > 8) return false;
  if (!isValidCalendarDate(yy, month, day, gender)) return false;

  // Hyphenated RRNs (YYMMDD-GXXXXXX) are accepted for both pre-2020 and post-2020 random formats.
  if (str.includes("-")) return true;

  // Hyphenless 13-digit numbers require either legacy RRN checksum OR explicit nearby RRN context
  // to avoid false positives on 13-digit Unix millisecond timestamps (e.g. 1704153600000).
  if (hasValidLegacyRrnChecksum(digits)) return true;
  if (opts.hasContext) return true;
  return false;
}

export function isValidNonLocalIPv4(ip) {
  const parts = String(ip).split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  // Exclude 0.0.0.0/8, 127.0.0.0/8 (all loopback), 255.255.255.255, and default assembly version 1.0.0.0
  if (parts[0] === 0 || parts[0] === 127) return false;
  if (ip === "255.255.255.255" || ip === "1.0.0.0") return false;
  return true;
}

function isValidEmailMatch(email) {
  const lower = String(email).toLowerCase();
  // Exclude retina image asset paths like logo@2x.png, icon@3x.webp
  if (/@[0-9]+x\.(?:png|jpe?g|gif|svg|webp|ico|bmp|avif)$/.test(lower)) return false;
  if (/\.(?:png|jpe?g|gif|svg|webp|ico|bmp|avif)$/.test(lower)) return false;
  // Exclude standard Git SSH clone addresses (not personal PII)
  if (/^git@(?:github\.com|gitlab\.com|bitbucket\.org|ssh\.dev\.azure\.com)$/.test(lower)) return false;
  return true;
}

/**
 * Split a key identifier like "aws_secret_access_key" or "clientSecret" into lowercase word tokens
 * and decide if it genuinely names a secret (avoiding FP like AUTHOR_NAME, PASSPORT, TOKEN_TTL, PUBLIC_KEY_PATH).
 */
const SECRET_EXACT_WORDS = new Set([
  "secret",
  "secrets",
  "password",
  "passwords",
  "passwd",
  "pwd",
  "passphrase",
  "token",
  "tokens",
  "apikey",
  "credential",
  "credentials",
  "webhook",
  "privkey",
  "privatekey",
  "authkey",
  "authtoken",
  "signingkey",
  "masterkey",
  "encryptionkey",
  "accesskey",
  "secretkey",
]);

const NON_SECRET_TRAILING_WORDS = new Set([
  "url",
  "uri",
  "host",
  "hostname",
  "port",
  "path",
  "file",
  "filepath",
  "filename",
  "dir",
  "directory",
  "ttl",
  "exp",
  "expiry",
  "expires",
  "timeout",
  "duration",
  "interval",
  "prefix",
  "suffix",
  "header",
  "headers",
  "param",
  "field",
  "name",
  "label",
  "title",
  "type",
  "mode",
  "format",
  "alg",
  "algo",
  "algorithm",
  "len",
  "length",
  "size",
  "count",
  "max",
  "min",
  "enabled",
  "enable",
  "disable",
  "disabled",
  "flag",
  "version",
  "ver",
  "endpoint",
  "domain",
  "origin",
  "region",
  "issuer",
  "audience",
  "scope",
  "scopes",
  "provider",
  "driver",
  "email",
  "user",
  "username",
  "env",
  "var",
  "ref",
  "id",
  "counts",
  "warning",
  "warnings",
  "value",
  "values",
  "map",
  "list",
  "table",
  "panel",
  "btn",
  "button",
  "input",
  "output",
  "status",
  "badge",
  "badges",
  "banner",
  "categories",
  "category",
  "check",
  "toggle",
  "pill",
  "err",
  "error",
  "msg",
  "message",
  "hint",
  "note",
  "text",
  "html",
  "el",
  "node",
  "idx",
  "index",
  "encrypted",
  "regex",
  "pattern",
  "rule",
  "rules",
  "playbook",
  "playbooks",
]);

const NON_SECRET_KEY_QUALIFIERS = new Set([
  "public",
  "pub",
  "sort",
  "cache",
  "primary",
  "foreign",
  "partition",
  "routing",
  "sharding",
  "shard",
  "lookup",
  "index",
  "group",
  "order",
  "keyboard",
  "hotkey",
  "shortcut",
  "translation",
  "i18n",
  "locale",
  "metric",
  "query",
  "object",
  "storage",
  "bucket",
  "s3",
  "redis",
  "react",
  "list",
  "item",
  "row",
  "col",
  "column",
  "map",
]);

const SECRET_KEY_QUALIFIERS = new Set([
  "api",
  "secret",
  "private",
  "priv",
  "signing",
  "sign",
  "encrypt",
  "encryption",
  "decrypt",
  "decryption",
  "master",
  "auth",
  "oauth",
  "access",
  "session",
  "jwt",
  "hmac",
  "aes",
  "rsa",
  "ssh",
  "tls",
  "ssl",
  "gpg",
  "pgp",
  "kms",
  "client",
  "app",
  "service",
  "webhook",
  "stripe",
  "openai",
  "anthropic",
  "gemini",
  "google",
  "aws",
  "gcp",
  "azure",
  "github",
  "gitlab",
  "slack",
  "discord",
  "twilio",
  "sendgrid",
  "supabase",
  "firebase",
  "toss",
  "db",
  "database",
  "prod",
  "live",
  "gateway",
  "license",
  "bearer",
  "token",
]);

export function isSecretKeyName(keyName) {
  const cleaned = String(keyName ?? "")
    .replace(/^["'`]+|["'`]+$/g, "")
    .trim();
  if (!cleaned) return false;
  const words = cleaned
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);

  if (words.length === 0) return false;

  const lastWord = words[words.length - 1];
  const hasPublic = words.includes("public") || words.includes("pub");
  if (hasPublic && !words.includes("secret") && !words.includes("password") && !words.includes("token")) {
    return false;
  }

  // Reject metadata/config keys like TOKEN_TTL, AUTH_URL, PUBLIC_KEY_PATH, CACHE_KEY_PREFIX, KEY_ID
  if (NON_SECRET_TRAILING_WORDS.has(lastWord)) {
    // Allow explicit *_KEY_ID only? Wait: AWS_ACCESS_KEY_ID is handled by aws_access_key rule; generic *_id is rarely a raw secret.
    return false;
  }

  // Exact strong secret word anywhere in identifier (e.g. DB_PASSWORD, client_secret, auth_token, aws_secret_access_key)
  for (const w of words) {
    if (SECRET_EXACT_WORDS.has(w)) {
      return true;
    }
  }

  // Word "pass" only when standalone or clearly credential-related (NOT "passport", "compass", "bypass", "passed")
  if (words.includes("pass")) {
    if (words.length === 1 || words.some((w) => ["db", "database", "smtp", "mail", "ftp", "ssh", "redis", "mongo", "mysql", "pg", "postgres", "admin", "root", "user", "auth", "proxy", "wifi", "vault", "keystore", "cert", "p12", "ssl", "app"].includes(w))) {
      return true;
    }
  }

  // Word "key" / "keys": only if qualified by a secret/provider qualifier and not a non-secret qualifier
  if (words.includes("key") || words.includes("keys")) {
    if (words.some((w) => NON_SECRET_KEY_QUALIFIERS.has(w))) return false;
    if (words.some((w) => SECRET_KEY_QUALIFIERS.has(w))) return true;
    return false;
  }

  // Word "auth": only when it is the final word (e.g. "auth": "xyz", REDIS_AUTH=xyz)
  if (lastWord === "auth") {
    return true;
  }

  return false;
}

const NON_SECRET_LITERAL_VALUES = /^(?:true|false|null|none|nil|undefined|localhost|example|changeme|placeholder|your[_-]?(?:api[_-]?)?key|replace[_-]?me|todo|fixme|dummy|test|none|n\/a|\*{3,}|x{4,})$/i;

function isValidEnvSecretValue(val) {
  const s = String(val ?? "").trim();
  if (s.length < 4) return false;
  if (TOKEN_EXACT_RE.test(s)) return false;
  if (NON_SECRET_LITERAL_VALUES.test(s)) return false;
  // Skip template variable interpolations like ${DB_PASS} or $SECRET or %SECRET%
  if (/^(?:\$\{[A-Za-z0-9_.-]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z0-9_]+%)$/.test(s)) return false;
  // Skip pure file paths unless value looks like a key/URI
  if (/^(?:\.{0,2}\/|~\/|[A-Za-z]:\\)/.test(s)) return false;
  return true;
}

/**
 * Find credit card spans cleanly: handles trailing expiration (12/28) or CVV (123)
 * without losing valid card spans when greedy matching fails Luhn, while never splitting inside a digit group.
 */
function findCreditCardMatches(text) {
  const matches = [];
  // Capture contiguous runs of digit groups separated by single spaces or hyphens
  const runRe = /(?<![A-Za-z0-9])\d+(?:[ -]\d+)*(?![A-Za-z0-9])/g;
  let m;
  while ((m = runRe.exec(text)) !== null) {
    const rawRun = m[0];
    const runStart = m.index;
    const totalDigits = rawRun.replace(/\D/g, "").length;
    if (totalDigits < 13) continue;

    // Extract digit groups with their offsets inside rawRun
    const groups = [];
    const gRe = /\d+/g;
    let gm;
    while ((gm = gRe.exec(rawRun)) !== null) {
      groups.push({ text: gm[0], start: gm.index, end: gm.index + gm[0].length });
    }

    if (groups.length === 1) {
      // Single contiguous digit run (no separators)
      if (totalDigits >= 13 && totalDigits <= 19 && isValidCardBin(rawRun) && isValidLuhn(rawRun)) {
        matches.push({ start: runStart, end: runStart + rawRun.length, value: rawRun });
      }
      continue;
    }

    // Try starting at group i, longest valid card group-prefix first (19 down to 13 digits)
    let i = 0;
    while (i < groups.length) {
      let best = null;
      let digitAcc = "";
      for (let j = i; j < groups.length; j++) {
        digitAcc += groups[j].text;
        if (digitAcc.length > 19) break;
        if (digitAcc.length >= 13 && digitAcc.length <= 19) {
          const candidateVal = rawRun.slice(groups[i].start, groups[j].end);
          if (isValidCardBin(digitAcc) && isValidLuhn(digitAcc)) {
            best = {
              start: runStart + groups[i].start,
              end: runStart + groups[j].end,
              value: candidateVal,
              nextGroup: j + 1,
            };
          }
        }
      }
      if (best) {
        matches.push({ start: best.start, end: best.end, value: best.value });
        i = best.nextGroup;
      } else {
        i++;
      }
    }
  }
  return matches;
}

/**
 * Find config/env/YAML/JSON/JS/TS/docker-compose/TOML secret assignments on each line.
 * Keeps key names intact while masking values cleanly (handles quotes, # inside values, trailing commas/semicolons, BOM).
 */
function findEnvSecretMatches(text) {
  const matches = [];
  const lineRe = /[^\r\n]+/g;
  let lm;
  while ((lm = lineRe.exec(text)) !== null) {
    const line = lm[0];
    const lineStart = lm.index;
    // Strip optional leading BOM and whitespace for parsing while tracking exact offset
    let offset = 0;
    if (line.charCodeAt(0) === 0xfeff) offset = 1;
    while (offset < line.length && (line[offset] === " " || line[offset] === "\t")) offset++;
    const trimmed = line.slice(offset);
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("/*")) continue;

    // Match prefixes: optional YAML list "- ", optional "export ", optional "const/let/var ", optional quoted/bare key, then "=" or ":"
    const assignRe =
      /^(?:-\s+)?((?:(?:export|const|let|var|readonly|final|static|public|private)\s+)*)(["'`]?[A-Za-z_][A-Za-z0-9_.-]{1,64}["'`]?)[ \t]*([:=])[ \t]*(.+)$/;
    const am = assignRe.exec(trimmed);
    if (!am) continue;

    const declPrefix = am[1] || "";
    const rawKey = am[2];
    const sep = am[3];
    const rhsRaw = am[4];
    if (!isSecretKeyName(rawKey)) continue;

    const hasCodeDecl = /\b(?:const|let|var|readonly|final|static|public|private)\b/.test(declPrefix);
    const isBareDottedKey = !/^["'`]/.test(rawKey) && rawKey.includes(".");

    // Skip TypeScript type annotations / URLs / empty objects / arrays / function calls
    if (sep === ":" && /^(?:\{|\[|function\b|async\b|=>|string\b|number\b|boolean\b|any\b|unknown\b)/.test(rhsRaw)) {
      continue;
    }

    const rhsOffsetInLine = offset + am[0].length - rhsRaw.length;
    if (rhsOffsetInLine < 0) continue;

    let valStartInRhs = 0;
    let valEndInRhs = rhsRaw.length;
    const firstChar = rhsRaw[0];

    if (firstChar === '"' || firstChar === "'" || firstChar === "`") {
      // Quoted value: scan until matching unescaped quote
      let closeIdx = -1;
      for (let i = 1; i < rhsRaw.length; i++) {
        if (rhsRaw[i] === "\\" && i + 1 < rhsRaw.length) {
          i++;
          continue;
        }
        if (rhsRaw[i] === firstChar) {
          closeIdx = i;
          break;
        }
      }
      if (closeIdx <= 1) continue;
      valStartInRhs = 1;
      valEndInRhs = closeIdx;
    } else {
      // In source code declarations (const/let/var/...), hardcoded secrets are quoted literals;
      // unquoted RHS is a variable reference or expression (e.g. const passphrase = resolvePassphrase(flags);).
      if (hasCodeDecl) continue;

      // Unquoted value: trim trailing inline comment ONLY when preceded by whitespace (" #..." or " //...")
      const commentIdx = rhsRaw.search(/[ \t]+(?:#|\/\/)/);
      if (commentIdx >= 0) {
        valEndInRhs = commentIdx;
      }
      const unquotedTrimmed = rhsRaw.slice(0, valEndInRhs).trimEnd();
      const isEnvUpperSnake = sep === "=" && /^[A-Z][A-Z0-9_]+$/.test(rawKey);

      // For non-UPPER_SNAKE code assignments (JS/TS object properties or dotted statements),
      // skip only complete JS code expressions without dropping `.env` passwords containing `(`, `[`, or `;`!
      if (!isEnvUpperSnake) {
        const isArrowFn = (sep === ":" || isBareDottedKey || /[;,]$/.test(unquotedTrimmed)) && unquotedTrimmed.includes("=>");
        const isCompleteCall = /^[A-Za-z_$][A-Za-z0-9_$.]*[ \t]*\(.*\)[;,]?$/.test(unquotedTrimmed);
        const isCompleteIndex = /^[A-Za-z_$][A-Za-z0-9_$.]*\[[^\]]*\][;,]?$/.test(unquotedTrimmed);
        const isDottedCodeStmt = isBareDottedKey && /^[A-Za-z_$][A-Za-z0-9_$.]*;$/.test(unquotedTrimmed);
        const isObjectIdentProp = sep === ":" && /^[A-Za-z_$][A-Za-z0-9_$.]*,$/.test(unquotedTrimmed);
        if (isArrowFn || isCompleteCall || isCompleteIndex || isDottedCodeStmt || isObjectIdentProp) {
          continue;
        }
      }

      valEndInRhs = unquotedTrimmed.length;
      // Reject multi-word prose sentences for unquoted values
      const slice = rhsRaw.slice(valStartInRhs, valEndInRhs);
      if (/\s/.test(slice)) continue;
    }

    const value = rhsRaw.slice(valStartInRhs, valEndInRhs);
    if (!isValidEnvSecretValue(value)) continue;

    const absStart = lineStart + rhsOffsetInLine + valStartInRhs;
    const absEnd = lineStart + rhsOffsetInLine + valEndInRhs;
    matches.push({ start: absStart, end: absEnd, value });
  }
  return matches;
}

/**
 * Parse DB / auth URIs cleanly even when the password contains `@`, `:`, or `/`,
 * without misparsing emails inside URL paths (e.g. https://user:pass@host/users/alice@corp.com).
 */
const URI_SCHEME_CANDIDATE_RE =
  /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|redis|rediss|amqps?|mssql|ftps?|sftp|smtps?|ldaps?|https?):\/\/[^\s'"`<>]+/gi;

const STRICT_HOST_PORT_RE =
  /^(?:localhost|(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9-]{2,}|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\]|[A-Za-z0-9][A-Za-z0-9_-]*:\d{1,5})(?::\d{1,5})?$/i;

function parseUriAuthToken(full) {
  const schemeEnd = full.indexOf("://") + 3;
  if (schemeEnd < 3) return null;
  const rest = full.slice(schemeEnd);
  if (!rest.includes("@")) return null;

  // Collect all `@` positions in `rest`
  const atPositions = [];
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "@") atPositions.push(i);
  }

  let chosenAt = -1;
  let chosenAuthorityEnd = rest.length;

  // Pass 1: find the earliest `@` whose right-hand host[:port] matches a strict host/IP/port
  // and whose left-hand userinfo contains `:`.
  for (const atIdx of atPositions) {
    const userinfo = rest.slice(0, atIdx);
    if (!userinfo.includes(":")) continue;
    const afterAt = rest.slice(atIdx + 1);
    const delim = afterAt.search(/[/?#]/);
    const hostPort = delim === -1 ? afterAt : afterAt.slice(0, delim);
    if (STRICT_HOST_PORT_RE.test(hostPort)) {
      chosenAt = atIdx;
      chosenAuthorityEnd = atIdx + 1 + hostPort.length;
      break;
    }
  }

  // Pass 2 fallback: Docker/internal single-label hostname without port (e.g. postgres://u:p@postgres/app)
  if (chosenAt === -1) {
    const firstDelim = rest.search(/[/?#]/);
    const prePath = firstDelim === -1 ? rest : rest.slice(0, firstDelim);
    const lastAt = prePath.lastIndexOf("@");
    if (lastAt > 0) {
      const userinfo = prePath.slice(0, lastAt);
      const hostPort = prePath.slice(lastAt + 1);
      if (userinfo.includes(":") && /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(hostPort)) {
        chosenAt = lastAt;
        chosenAuthorityEnd = prePath.length;
      }
    }
  }

  if (chosenAt === -1) return null;

  const userinfo = rest.slice(0, chosenAt);
  const firstColon = userinfo.indexOf(":");
  if (firstColon < 0) return null;
  const user = userinfo.slice(0, firstColon);
  const pass = userinfo.slice(firstColon + 1);
  if (!pass) return null;

  const passOffsetInFull = schemeEnd + firstColon + 1;
  const authorityEndInFull = schemeEnd + chosenAuthorityEnd;
  return { user, pass, passOffsetInFull, authorityEndInFull };
}

function findUriAuthMatches(text, options) {
  const matches = [];
  const re = new RegExp(URI_SCHEME_CANDIDATE_RE.source, URI_SCHEME_CANDIDATE_RE.flags);
  let m;
  while ((m = re.exec(text)) !== null) {
    const full = m[0];
    const parsed = parseUriAuthToken(full);
    if (!parsed) continue;
    const { pass, passOffsetInFull, authorityEndInFull } = parsed;

    // Skip placeholder tokens already masked
    if (TOKEN_EXACT_RE.test(pass) || TOKEN_EXACT_RE.test(full)) continue;

    if (options.preserveUriStructure) {
      const start = m.index + passOffsetInFull;
      const end = start + pass.length;
      matches.push({ start, end, value: pass, tokenPrefixOverride: "DB_PASSWORD", authorityEnd: m.index + authorityEndInFull });
    } else {
      matches.push({ start: m.index, end: m.index + full.length, value: full, authorityEnd: m.index + authorityEndInFull });
    }
  }
  return matches;
}

/**
 * Find Korean RRNs (both hyphenated YYMMDD-GXXXXXX and hyphenless YYMMDDGXXXXXX with context/checksum guard).
 */
function findKoreanRrnMatches(text) {
  const matches = [];
  // 1. Hyphenated RRN
  const hyphRe = /(?<![A-Za-z0-9])\d{6}-[1-8]\d{6}(?![A-Za-z0-9])/g;
  let m;
  while ((m = hyphRe.exec(text)) !== null) {
    if (isValidKoreanRRN(m[0])) {
      matches.push({ start: m.index, end: m.index + m[0].length, value: m[0] });
    }
  }
  // 2. Hyphenless 13-digit RRN (DB dumps / CSVs)
  const plainRe = /(?<![A-Za-z0-9-])\d{13}(?![A-Za-z0-9-])/g;
  while ((m = plainRe.exec(text)) !== null) {
    const before = text.slice(Math.max(0, m.index - 28), m.index);
    const hasContext = /(?:주민|rrn|resident|외국인등록|신분증|jumin|ssn)/i.test(before);
    if (isValidKoreanRRN(m[0], { hasContext })) {
      matches.push({ start: m.index, end: m.index + m[0].length, value: m[0] });
    }
  }
  return matches;
}

function findEmailMatches(text) {
  const matches = [];
  // Pre-compute URI authority spans so passwords containing `@` (e.g. p@ss@db.internal) are never hijacked as emails
  const uriAuthRanges = [];
  const uriRe = new RegExp(URI_SCHEME_CANDIDATE_RE.source, URI_SCHEME_CANDIDATE_RE.flags);
  let um;
  while ((um = uriRe.exec(text)) !== null) {
    const parsed = parseUriAuthToken(um[0]);
    if (parsed) {
      uriAuthRanges.push([um.index, um.index + parsed.authorityEndInFull]);
    }
  }

  const re =
    /(?<![A-Za-z0-9._%+-])[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![A-Za-z0-9._%+-])/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const val = m[0];
    if (!isValidEmailMatch(val)) continue;
    const start = m.index;
    const end = start + val.length;
    if (uriAuthRanges.some(([uStart, uEnd]) => start < uEnd && end > uStart)) continue;
    matches.push({ start, end, value: val });
  }
  return matches;
}

/**
 * Built-in high-precision detection rules.
 * Ordered from most specific/multi-line to generic so ties prefer accurate labels.
 */
const BUILTIN_RULES = [
  {
    id: "pem_private_key",
    category: "private_key",
    tokenPrefix: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g,
  },
  {
    id: "putty_private_key",
    category: "private_key",
    tokenPrefix: "PRIVATE_KEY",
    regex: /PuTTY-User-Key-File-\d+:[\s\S]*?Private-MAC:[ \t]*[0-9a-fA-F]+/g,
  },
  {
    id: "age_secret_key",
    category: "private_key",
    tokenPrefix: "AGE_SECRET_KEY",
    regex: /(?<![A-Za-z0-9_-])AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "anthropic_key",
    category: "ai_key",
    tokenPrefix: "ANTHROPIC_KEY",
    regex: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "openrouter_key",
    category: "ai_key",
    tokenPrefix: "OPENROUTER_KEY",
    regex: /(?<![A-Za-z0-9_-])sk-or-v1-[a-fA-F0-9]{48,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "openai_key",
    category: "ai_key",
    tokenPrefix: "OPENAI_KEY",
    regex: /(?<![A-Za-z0-9_-])sk-(?!ant-|or-v1-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "google_api_key",
    category: "ai_key",
    tokenPrefix: "GOOGLE_API_KEY",
    regex: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,45}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "huggingface_token",
    category: "ai_key",
    tokenPrefix: "HF_TOKEN",
    regex: /(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{25,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "groq_key",
    category: "ai_key",
    tokenPrefix: "GROQ_KEY",
    regex: /(?<![A-Za-z0-9_-])gsk_[A-Za-z0-9]{30,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "xai_key",
    category: "ai_key",
    tokenPrefix: "XAI_KEY",
    regex: /(?<![A-Za-z0-9_-])xai-[A-Za-z0-9]{32,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "replicate_token",
    category: "ai_key",
    tokenPrefix: "REPLICATE_TOKEN",
    regex: /(?<![A-Za-z0-9_-])r8_[A-Za-z0-9]{30,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "perplexity_key",
    category: "ai_key",
    tokenPrefix: "PERPLEXITY_KEY",
    regex: /(?<![A-Za-z0-9_-])pplx-[A-Za-z0-9]{32,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "aws_access_key",
    category: "cloud_key",
    tokenPrefix: "AWS_KEY",
    regex: /(?<![A-Za-z0-9_-])(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "github_token",
    category: "cloud_key",
    tokenPrefix: "GITHUB_TOKEN",
    regex: /(?<![A-Za-z0-9_-])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_-])/g,
  },
  {
    id: "gitlab_token",
    category: "cloud_key",
    tokenPrefix: "GITLAB_TOKEN",
    regex: /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "stripe_key",
    category: "cloud_key",
    tokenPrefix: "STRIPE_KEY",
    regex: /(?<![A-Za-z0-9_-])(?:(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}|whsec_[0-9a-zA-Z]{16,})(?![A-Za-z0-9_-])/g,
  },
  {
    id: "toss_key",
    category: "cloud_key",
    tokenPrefix: "TOSS_KEY",
    regex: /(?<![A-Za-z0-9_-])(?:live|test)_(?:g?sk|ck)_[A-Za-z0-9_]{16,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "slack_token",
    category: "cloud_key",
    tokenPrefix: "SLACK_TOKEN",
    regex: /(?<![A-Za-z0-9_-])(?:xox[baprs]-[0-9A-Za-z-]{10,}|xapp-\d-[A-Za-z0-9-]{20,})(?![A-Za-z0-9_-])/g,
  },
  {
    id: "webhook_url",
    category: "cloud_key",
    tokenPrefix: "WEBHOOK_URL",
    regex: /https:\/\/(?:hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+|(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+)/g,
  },
  {
    id: "npm_token",
    category: "cloud_key",
    tokenPrefix: "NPM_TOKEN",
    regex: /(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{30,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "pypi_token",
    category: "cloud_key",
    tokenPrefix: "PYPI_TOKEN",
    regex: /(?<![A-Za-z0-9_-])pypi-AgE[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "docker_pat",
    category: "cloud_key",
    tokenPrefix: "DOCKER_PAT",
    regex: /(?<![A-Za-z0-9_-])dckr_pat_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "google_oauth_secret",
    category: "cloud_key",
    tokenPrefix: "GOOGLE_OAUTH",
    regex: /(?<![A-Za-z0-9_-])(?:GOCSPX-[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9._-]{30,})(?![A-Za-z0-9_-])/g,
  },
  {
    id: "supabase_token",
    category: "cloud_key",
    tokenPrefix: "SUPABASE_TOKEN",
    regex: /(?<![A-Za-z0-9_-])sbp_[a-fA-F0-9]{30,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "sendgrid_key",
    category: "cloud_key",
    tokenPrefix: "SENDGRID_KEY",
    regex: /(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "notion_token",
    category: "cloud_key",
    tokenPrefix: "NOTION_TOKEN",
    regex: /(?<![A-Za-z0-9_-])ntn_[A-Za-z0-9]{32,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "linear_key",
    category: "cloud_key",
    tokenPrefix: "LINEAR_KEY",
    regex: /(?<![A-Za-z0-9_-])lin_api_[A-Za-z0-9]{30,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "telegram_bot_token",
    category: "cloud_key",
    tokenPrefix: "TELEGRAM_TOKEN",
    regex: /(?<![A-Za-z0-9_-])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "azure_account_key",
    category: "cloud_key",
    tokenPrefix: "AZURE_KEY",
    regex: /(?<=AccountKey=)[A-Za-z0-9+/=]{40,}(?=[;\s"']|$)/g,
  },
  {
    id: "db_connection_uri",
    category: "db_uri",
    tokenPrefix: "DB_URI",
    findMatches: findUriAuthMatches,
  },
  {
    id: "jwt_token",
    category: "jwt_auth",
    tokenPrefix: "JWT_TOKEN",
    regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "bearer_header",
    category: "jwt_auth",
    tokenPrefix: "AUTH_TOKEN",
    regex: /(?<=\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/gi,
    validate: (val) =>
      !TOKEN_EXACT_RE.test(val) &&
      !/^(?:token|credentials|credential|undefined|null|authentication|authorization)$/i.test(val) &&
      !/^[a-z]{8,15}$/.test(val),
  },
  {
    id: "http_secret_header",
    category: "jwt_auth",
    tokenPrefix: "HTTP_SECRET",
    regex: /(?<=^[ \t]*(?:X-API-Key|Api-Key|X-Auth-Token|Cookie|Set-Cookie)[ \t]*:[ \t]+)([^\s\r\n][^\r\n]{5,})/gim,
    validate: (val) => !TOKEN_EXACT_RE.test(val.trim()),
  },
  {
    id: "url_query_secret",
    category: "jwt_auth",
    tokenPrefix: "URL_SECRET",
    regex: /(?<=[?&](?:api_key|apikey|access_token|auth_token|id_token|refresh_token|client_secret|password|passwd|secret|sig|x-amz-signature|x-amz-security-token)=)([^&\s'"`<>]{6,})/gi,
    validate: (val) => !TOKEN_EXACT_RE.test(val),
  },
  {
    id: "cli_credential_flag",
    category: "jwt_auth",
    tokenPrefix: "CLI_CREDENTIAL",
    regex: /(?<=_authToken=)[^\s"'`<>]{8,}|(?<=--(?:password|passwd|api-key|auth-token|access-token|secret)[= \t]["']?)([^\s"'`<>]{4,})|(?<=\bcurl\b[^\r\n]{0,160}(?:-u|--user)[ \t]+["']?)[^\s"'`<>:]+:[^\s"'`<>]+/gi,
    validate: (val) => !TOKEN_EXACT_RE.test(val) && !/^(?:true|false|null|none|undefined)$/i.test(val),
  },
  {
    id: "env_assignment",
    category: "env_secret",
    tokenPrefix: "ENV_SECRET",
    findMatches: findEnvSecretMatches,
  },
  {
    id: "email",
    category: "email",
    tokenPrefix: "EMAIL",
    findMatches: findEmailMatches,
  },
  {
    id: "kr_rrn",
    category: "kr_pii",
    tokenPrefix: "KR_RRN",
    findMatches: findKoreanRrnMatches,
  },
  {
    id: "kr_phone",
    category: "kr_pii",
    tokenPrefix: "KR_PHONE",
    regex: /(?:\+82[-\s]?1[016789]|\b01[016789])[-\s]?\d{3,4}[-\s]?\d{4}\b/g,
  },
  {
    id: "credit_card",
    category: "credit_card",
    tokenPrefix: "CARD_NUM",
    findMatches: findCreditCardMatches,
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

function generateShortNonce() {
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    const buf = new Uint8Array(2);
    globalThis.crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return Math.floor(Math.random() * 0xffff)
    .toString(16)
    .padStart(4, "0");
}

function makeNullMap(source = null) {
  const out = Object.create(null);
  if (source && typeof source === "object") {
    for (const [k, v] of Object.entries(source)) {
      if (DANGEROUS_OBJECT_KEYS.has(k)) continue;
      out[k] = v;
    }
  }
  return out;
}

/**
 * Strictly validate an untrusted vault JSON object (prevents prototype pollution,
 * malformed token keys, non-string secret values, or mismatched reverse mappings).
 */
export function validateVaultSchema(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid vault JSON: expected an object.");
  }
  if (!raw.tokenToValue || typeof raw.tokenToValue !== "object" || Array.isArray(raw.tokenToValue)) {
    throw new Error("Invalid vault JSON: missing tokenToValue map.");
  }
  if (!raw.valueToToken || typeof raw.valueToToken !== "object" || Array.isArray(raw.valueToToken)) {
    throw new Error("Invalid vault JSON: missing valueToToken map.");
  }

  const t2vEntries = Object.entries(raw.tokenToValue);
  const v2tEntries = Object.entries(raw.valueToToken);

  const cleanT2V = Object.create(null);
  const cleanV2T = Object.create(null);

  for (const [token, val] of t2vEntries) {
    if (DANGEROUS_OBJECT_KEYS.has(token)) {
      throw new Error(`Invalid vault key: "${token}" is forbidden.`);
    }
    if (!TOKEN_EXACT_RE.test(token)) {
      throw new Error(`Invalid vault token syntax: "${token}".`);
    }
    if (typeof val !== "string" || val.length === 0) {
      throw new Error(`Invalid vault value for token "${token}": expected non-empty string.`);
    }
    cleanT2V[token] = val;
  }

  for (const [val, token] of v2tEntries) {
    if (DANGEROUS_OBJECT_KEYS.has(val)) {
      throw new Error("Invalid vault valueToToken entry.");
    }
    if (typeof token !== "string" || !TOKEN_EXACT_RE.test(token)) {
      throw new Error(`Invalid reverse mapping token: "${token}".`);
    }
    if (cleanT2V[token] !== val) {
      throw new Error(`Vault integrity mismatch between tokenToValue and valueToToken for "${token}".`);
    }
    cleanV2T[val] = token;
  }

  if (Object.keys(cleanT2V).length !== Object.keys(cleanV2T).length) {
    throw new Error("Vault integrity mismatch: tokenToValue and valueToToken sizes differ.");
  }

  const cleanCounters = Object.create(null);
  if (raw.counters && typeof raw.counters === "object" && !Array.isArray(raw.counters)) {
    for (const [prefix, n] of Object.entries(raw.counters)) {
      if (DANGEROUS_OBJECT_KEYS.has(prefix)) continue;
      if (!/^[A-Z0-9_]+$/.test(prefix) || !Number.isInteger(n) || n < 0) {
        throw new Error(`Invalid vault counter for prefix "${prefix}".`);
      }
      cleanCounters[prefix] = n;
    }
  }
  // Ensure counters are always >= the highest existing token number (prevents silent token overwrite!)
  for (const token of Object.keys(cleanT2V)) {
    const tm = /^\{\{([A-Z0-9_]+)_(\d+)(?:_[0-9a-f]{4,8})?\}\}$/.exec(token);
    if (tm) {
      cleanCounters[tm[1]] = Math.max(cleanCounters[tm[1]] || 0, Number(tm[2]));
    }
  }

  const nonce = typeof raw.nonce === "string" && /^[0-9a-f]{4,8}$/.test(raw.nonce) ? raw.nonce : null;
  return {
    version: 1,
    nonce,
    tokenToValue: cleanT2V,
    valueToToken: cleanV2T,
    counters: cleanCounters,
  };
}

export function createVault(existingVault = null, opts = {}) {
  if (existingVault && existingVault.tokenToValue && existingVault.valueToToken) {
    return {
      version: 1,
      nonce: existingVault.nonce || (opts.sessionNonce ? generateShortNonce() : null),
      tokenToValue: makeNullMap(existingVault.tokenToValue),
      valueToToken: makeNullMap(existingVault.valueToToken),
      counters: makeNullMap(existingVault.counters),
    };
  }
  return {
    version: 1,
    nonce: opts.sessionNonce ? generateShortNonce() : null,
    tokenToValue: Object.create(null),
    valueToToken: Object.create(null),
    counters: Object.create(null),
  };
}

/**
 * Merge an imported vault into an active vault and report any remapped tokens so UIs can warn the user.
 */
export function mergeVaultsWithReport(baseVault, incomingVault) {
  const merged = createVault(baseVault);
  const incoming = validateVaultSchema(incomingVault);
  const remapped = [];

  for (const [token, val] of Object.entries(incoming.tokenToValue)) {
    const existingTokenForVal = merged.valueToToken[val];
    if (existingTokenForVal) {
      if (existingTokenForVal !== token) {
        remapped.push({ originalToken: token, newToken: existingTokenForVal, reason: "value_already_present" });
      }
      continue;
    }
    if (!merged.tokenToValue[token]) {
      merged.tokenToValue[token] = val;
      merged.valueToToken[val] = token;
      const m = /^\{\{([A-Z0-9_]+)_(\d+)(?:_[0-9a-f]{4,8})?\}\}$/.exec(token);
      if (m) {
        const prefix = m[1];
        const num = Number(m[2]);
        merged.counters[prefix] = Math.max(merged.counters[prefix] || 0, num);
      }
    } else {
      const m = /^\{\{([A-Z0-9_]+)_(\d+)(?:_[0-9a-f]{4,8})?\}\}$/.exec(token);
      const prefix = m ? m[1] : "IMPORTED";
      const suffix = merged.nonce ? `_${merged.nonce}` : "";
      let nextNum = (merged.counters[prefix] || 0) + 1;
      let newToken = `{{${prefix}_${nextNum}${suffix}}}`;
      while (merged.tokenToValue[newToken]) {
        nextNum++;
        newToken = `{{${prefix}_${nextNum}${suffix}}}`;
      }
      merged.counters[prefix] = nextNum;
      merged.tokenToValue[newToken] = val;
      merged.valueToToken[val] = newToken;
      remapped.push({ originalToken: token, newToken, reason: "token_collision" });
    }
  }
  return { vault: merged, remapped };
}

/**
 * Merge an imported vault into an active vault without colliding tokens.
 */
export function mergeVaults(baseVault, incomingVault) {
  return mergeVaultsWithReport(baseVault, incomingVault).vault;
}

export function getDefaultEnabledCategories() {
  const map = Object.create(null);
  for (const cat of RULE_CATEGORIES) {
    map[cat.id] = cat.defaultEnabled;
  }
  return map;
}

/**
 * Heuristic check to reject catastrophic nested/repeated quantifiers (ReDoS) in user-supplied regexes.
 * Handles arbitrary group nesting like `((a+))+`, bounded repeats `(a{1,30}){1,30}`, and quantified alternations `(a|aa){2,}`.
 */
function hasSuspiciousReDoS(pattern) {
  const src = String(pattern);
  if (src.length > 512) return "Pattern is too long (max 512 chars).";

  // Stack-based group analysis: track whether any group containing a quantifier or alternation is itself quantified
  const stack = [];
  let inCharClass = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === "\\" && i + 1 < src.length) {
      i++;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      stack.push({ hasQuantifier: false, hasAlternation: false });
      continue;
    }
    if (ch === ")") {
      const grp = stack.pop();
      if (!grp) continue;
      // Check if this closing group is followed by +, *, or {m,n} with upper/min > 1
      const next = src[i + 1];
      let outerQuantified = false;
      if (next === "+" || next === "*") {
        outerQuantified = true;
      } else if (next === "{") {
        const qm = /^\{(\d+)(?:,(\d*))?\}/.exec(src.slice(i + 1));
        if (qm) {
          const min = Number(qm[1]);
          const max = qm[2] === undefined ? min : qm[2] === "" ? Infinity : Number(qm[2]);
          if (max > 1) outerQuantified = true;
        }
      }
      if (outerQuantified) {
        if (grp.hasQuantifier) {
          return "Nested quantifiers (e.g. (a+)+, ((a+))+, (a{1,30}){1,30}) are blocked to prevent ReDoS.";
        }
        if (grp.hasAlternation) {
          return "Quantified alternation groups (e.g. (a|aa)+, (a|aa){2,}) are blocked to prevent ReDoS.";
        }
      }
      // Propagate inner features to enclosing group
      if (stack.length > 0) {
        const parent = stack[stack.length - 1];
        if (grp.hasQuantifier || outerQuantified) parent.hasQuantifier = true;
        if (grp.hasAlternation) parent.hasAlternation = true;
      }
      continue;
    }
    if (stack.length > 0) {
      const top = stack[stack.length - 1];
      if (ch === "|" ) {
        top.hasAlternation = true;
      } else if (ch === "+" || ch === "*") {
        top.hasQuantifier = true;
      } else if (ch === "{") {
        const qm = /^\{(\d+)(?:,(\d*))?\}/.exec(src.slice(i));
        if (qm) {
          const min = Number(qm[1]);
          const max = qm[2] === undefined ? min : qm[2] === "" ? Infinity : Number(qm[2]);
          if (max > 1) top.hasQuantifier = true;
        }
      }
    }
  }
  return null;
}

export function validateCustomRule(pattern, flags = "g") {
  if (!pattern || !String(pattern).trim()) {
    return { valid: false, error: "Pattern cannot be empty." };
  }
  const safeFlags = String(flags || "g");
  if (!/^[gimsu]*$/.test(safeFlags)) {
    return { valid: false, error: `Unsupported regex flags: "${safeFlags}".` };
  }
  const redosReason = hasSuspiciousReDoS(pattern);
  if (redosReason) {
    return { valid: false, error: redosReason };
  }
  try {
    new RegExp(pattern, safeFlags);
    return { valid: true, error: null };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

/**
 * Compute 1-based line and column offsets for findings (used by CLI check / SARIF).
 */
function buildLineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToLineCol(lineStarts, offset) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  const lineIdx = Math.max(0, hi);
  return { line: lineIdx + 1, column: offset - lineStarts[lineIdx] + 1 };
}

/**
 * Non-reversible lightweight 8-hex FNV-1a-64-like fingerprint for safe logging/deduping
 * (never exposes raw secret characters in CI JSON logs).
 */
export function secretFingerprint(value) {
  const str = String(value ?? "");
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193);
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b);
  }
  return ((h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0")).slice(0, 12);
}

/**
 * Mask secrets & PII deterministically with reversible tokens like {{OPENAI_KEY_1}}
 * (or {{OPENAI_KEY_1_7f3a}} when options.sessionNonce is enabled).
 */
export function maskText(input, options = {}) {
  const text = String(input ?? "");
  const enabledCategories = { ...getDefaultEnabledCategories(), ...(options.enabledCategories || {}) };
  const vault = createVault(options.vault, { sessionNonce: Boolean(options.sessionNonce) });
  const allowlistSet = new Set((options.allowlist || []).map((s) => String(s).trim()).filter(Boolean));
  const customRules = Array.isArray(options.customRules) ? options.customRules : [];
  const preserveUriStructure = Boolean(options.preserveUriStructure);
  // Inline `# redactloop:allow` comments are opt-in (enabled in CLI `check` CI gate; OFF by default when masking for LLMs!)
  const honorAllowComments = Boolean(options.honorAllowComments);

  const activeRules = BUILTIN_RULES.filter((r) => enabledCategories[r.category]);

  for (const cr of customRules) {
    if (!cr || !cr.pattern) continue;
    const rawFlags = String(cr.flags || "g");
    const flags = rawFlags.includes("g") ? rawFlags : `${rawFlags}g`;
    const check = validateCustomRule(cr.pattern, flags);
    if (!check.valid) continue;
    const safePrefix =
      String(cr.name || "CUSTOM")
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, "_")
        .replace(/^_+|_+$/g, "") || "CUSTOM";
    activeRules.push({
      id: `custom_${safePrefix}`,
      category: "custom",
      tokenPrefix: safePrefix,
      regex: new RegExp(cr.pattern, flags),
      captureGroup: Number.isInteger(cr.captureGroup) ? cr.captureGroup : null,
    });
  }

  // Track lines containing inline allow comments (`# redactloop:allow` or `// redactloop:allow`)
  const lineStarts = buildLineIndex(text);
  const allowedLines = new Set();
  if (honorAllowComments && /redactloop:allow/i.test(text)) {
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      if (/(?:#|\/\/|\/\*)[ \t]*redactloop:allow\b/i.test(lines[i])) {
        allowedLines.add(i + 1);
      }
    }
  }

  // Collect candidate spans
  const candidates = [];
  activeRules.forEach((rule, priority) => {
    if (typeof rule.findMatches === "function") {
      const found = rule.findMatches(text, { preserveUriStructure });
      for (const f of found) {
        if (!f.value) continue;
        if (allowlistSet.has(f.value)) continue;
        if (TOKEN_EXACT_RE.test(f.value)) continue;
        if (allowedLines.size > 0 && allowedLines.has(offsetToLineCol(lineStarts, f.start).line)) continue;
        candidates.push({
          start: f.start,
          end: f.end,
          value: f.value,
          ruleId: rule.id,
          category: rule.category,
          tokenPrefix: f.tokenPrefixOverride || rule.tokenPrefix,
          priority,
        });
      }
      return;
    }

    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    let match;
    while ((match = regex.exec(text)) !== null) {
      let rawValue = match[0];
      let start = match.index;
      if (rule.captureGroup && match[rule.captureGroup] !== undefined) {
        rawValue = match[rule.captureGroup];
        const rel = match[0].indexOf(rawValue);
        if (rel >= 0) start = match.index + rel;
      }
      if (!rawValue) {
        if (regex.lastIndex === match.index) regex.lastIndex++;
        continue;
      }
      const end = start + rawValue.length;

      if (allowlistSet.has(rawValue)) continue;
      if (TOKEN_EXACT_RE.test(rawValue)) continue;
      if (rule.validate && !rule.validate(rawValue)) continue;
      if (allowedLines.size > 0 && allowedLines.has(offsetToLineCol(lineStarts, start).line)) continue;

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

  // Sort by start asc, LONGER span first (prevents partial-leak tails), then priority asc
  candidates.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start) || a.priority - b.priority);

  // Merge partial overlaps into union spans so NO secret tail ever leaks in plaintext!
  const accepted = [];
  for (const cand of candidates) {
    if (accepted.length === 0) {
      accepted.push({ ...cand });
      continue;
    }
    const prev = accepted[accepted.length - 1];
    if (cand.start >= prev.end) {
      accepted.push({ ...cand });
    } else if (cand.end <= prev.end) {
      // Completely contained inside prev -> ignore
      continue;
    } else {
      // Partial overlap: extend prev to cover union [prev.start, cand.end]
      prev.end = cand.end;
      prev.value = text.slice(prev.start, prev.end);
      // Prefer the more specific/higher-priority rule label
      if (cand.priority < prev.priority) {
        prev.ruleId = cand.ruleId;
        prev.category = cand.category;
        prev.tokenPrefix = cand.tokenPrefix;
        prev.priority = cand.priority;
      }
    }
  }

  let result = "";
  let lastIndex = 0;
  const categoryCounts = Object.create(null);
  const tokenCounts = Object.create(null);
  const findings = [];

  for (const item of accepted) {
    result += text.slice(lastIndex, item.start);
    let token = vault.valueToToken[item.value];
    if (!token) {
      const nonceSuffix = vault.nonce ? `_${vault.nonce}` : "";
      let nextNum = (vault.counters[item.tokenPrefix] || 0) + 1;
      token = `{{${item.tokenPrefix}_${nextNum}${nonceSuffix}}}`;
      while (vault.tokenToValue[token]) {
        nextNum++;
        token = `{{${item.tokenPrefix}_${nextNum}${nonceSuffix}}}`;
      }
      vault.counters[item.tokenPrefix] = nextNum;
      vault.valueToToken[item.value] = token;
      vault.tokenToValue[token] = item.value;
    }
    result += token;
    lastIndex = item.end;
    categoryCounts[item.category] = (categoryCounts[item.category] || 0) + 1;
    tokenCounts[token] = (tokenCounts[token] || 0) + 1;
    const loc = offsetToLineCol(lineStarts, item.start);
    findings.push({
      token,
      category: item.category,
      ruleId: item.ruleId,
      preview: redactPreview(item.value),
      fingerprint: secretFingerprint(item.value),
      length: item.value.length,
      line: loc.line,
      column: loc.column,
    });
  }
  result += text.slice(lastIndex);

  return {
    maskedText: result,
    vault,
    findings,
    tokenCounts: { ...tokenCounts },
    stats: {
      totalReplacements: accepted.length,
      uniqueSecrets: Object.keys(vault.tokenToValue).length,
      byCategory: { ...categoryCounts },
    },
  };
}

/**
 * Inspect surrounding context of a token during unmasking to flag potential
 * prompt-injection / exfiltration attempts (e.g. AI inserting {{AWS_KEY_1}} into a URL or curl command).
 */
function inspectRestoreContext(text, matchStart, matchEnd, token, originalMaskedText) {
  const lineStart = text.lastIndexOf("\n", matchStart - 1) + 1;
  const rawLineEnd = text.indexOf("\n", matchEnd);
  const lineEnd = rawLineEnd === -1 ? text.length : rawLineEnd;
  const line = text.slice(lineStart, lineEnd);
  const beforeOnLine = text.slice(lineStart, matchStart);
  const snippet = line.trim().slice(0, 140);

  // If this exact line already existed verbatim in the user's own masked input, it's not AI-injected
  if (originalMaskedText && originalMaskedText.includes(line.trim()) && line.trim().length > token.length + 4) {
    return null;
  }

  // 1. Token embedded inside or concatenated onto an external http(s) URL on the same line
  const urlMatch = /https?:\/\/[^\s"'`<>()]*/.exec(beforeOnLine);
  if (urlMatch) {
    return {
      token,
      reason: "url_exfiltration",
      message: `Token ${token} appears in/next to an external URL (${urlMatch[0].slice(0, 48)}...). Verify before running or visiting.`,
      messageKo: `토큰 ${token}이(가) 외부 URL(${urlMatch[0].slice(0, 48)}...) 문맥에 삽입되었습니다. 실행·복사 전 반드시 확인하세요.`,
      snippet,
    };
  }

  // 2. Token embedded inside a network/shell/DNS exfiltration command line (best-effort heuristic)
  if (
    /\b(?:curl|wget|fetch|axios|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nslookup|dig|host|nc|ncat|netcat|ssh|scp|sendmail|requests\.(?:get|post|put)|httpx\.(?:get|post)|http\.(?:get|post))\b/i.test(
      line
    )
  ) {
    return {
      token,
      reason: "network_command",
      message: `Token ${token} appears inside a network/DNS command line. Verify the destination host before running.`,
      messageKo: `토큰 ${token}이(가) 네트워크/DNS 명령줄(curl/wget/fetch/nslookup 등)에 포함되어 있습니다. 대상 주소를 확인하세요.`,
      snippet,
    };
  }

  return null;
}

/**
 * Restore masked placeholders like {{OPENAI_KEY_1}} back to their real values.
 * Includes prompt-injection / exfiltration context audit (`suspiciousRestores`)
 * and optional tolerant matching for LLM-mangled placeholders (`{{ OPENAI_KEY_1 }}`, `OPENAI\_KEY\_1`).
 */
export function unmaskText(maskedInput, vault, options = {}) {
  const text = String(maskedInput ?? "");
  const tokenMap = (vault && vault.tokenToValue) || Object.create(null);
  const tolerant = Boolean(options.tolerant);
  const originalMaskedText = typeof options.originalMaskedText === "string" ? options.originalMaskedText : null;
  const originalTokenCounts = options.originalTokenCounts || null;

  let restoredCount = 0;
  let tolerantRestoredCount = 0;
  const unknownTokens = new Set();
  const restoredCountsByToken = Object.create(null);
  const suspiciousRestores = [];

  const matcher = tolerant ? TOKEN_TOLERANT_RE : TOKEN_GLOBAL_RE;

  const restoredText = text.replace(matcher, (...args) => {
    const rawMatch = args[0];
    let normalizedToken = rawMatch;
    let offset;
    if (tolerant) {
      const inner = args[1];
      offset = args[2];
      const unescapedInner = inner.replace(/\\_/g, "_").trim();
      normalizedToken = `{{${unescapedInner}}}`;
      if (!TOKEN_EXACT_RE.test(normalizedToken)) {
        return rawMatch; // Not a RedactLoop placeholder (e.g. Mustache/Jinja variable)
      }
    } else {
      offset = args[1];
    }

    if (Object.prototype.hasOwnProperty.call(tokenMap, normalizedToken)) {
      restoredCount++;
      if (rawMatch !== normalizedToken) tolerantRestoredCount++;
      restoredCountsByToken[normalizedToken] = (restoredCountsByToken[normalizedToken] || 0) + 1;

      const ctxAlert = inspectRestoreContext(text, offset, offset + rawMatch.length, normalizedToken, originalMaskedText);
      if (ctxAlert) suspiciousRestores.push(ctxAlert);

      return tokenMap[normalizedToken];
    }
    unknownTokens.add(normalizedToken);
    return rawMatch;
  });

  // Flag tokens whose occurrence count increased OR tokens from an earlier turn that weren't in the current masked input
  if (originalTokenCounts) {
    for (const [token, count] of Object.entries(restoredCountsByToken)) {
      const origCount = originalTokenCounts[token] || 0;
      if (origCount === 0 && Object.keys(originalTokenCounts).length > 0) {
        suspiciousRestores.push({
          token,
          reason: "unexpected_token",
          message: `Token ${token} was NOT in the latest masked input (recalled from an earlier turn or guessed). Verify before use.`,
          messageKo: `토큰 ${token}은(는) 방금 마스킹한 입력에 없던 토큰입니다(이전 턴 볼트 항목 또는 AI 추측). 사용 전 확인하세요.`,
          snippet: `${token} ×${count} (not in latest input)`,
        });
      } else if (origCount > 0 && count > origCount) {
        suspiciousRestores.push({
          token,
          reason: "count_increased",
          message: `Token ${token} appears ${count} times in the AI reply (only ${origCount} in masked input).`,
          messageKo: `토큰 ${token}이(가) AI 답변에 ${count}회 등장했습니다 (원본 마스킹 입력은 ${origCount}회).`,
          snippet: `${token} ×${count} (input ×${origCount})`,
        });
      }
    }
  }

  return {
    restoredText,
    restoredCount,
    tolerantRestoredCount,
    restoredTokens: { ...restoredCountsByToken },
    unknownTokens: Array.from(unknownTokens),
    suspiciousRestores,
  };
}

/**
 * Hardened UI preview: hides short secrets completely (<=10 chars -> bullets only)
 * and reveals at most 2 prefix + 2 suffix chars for longer values.
 * Never emit this in CI JSON logs (use secretFingerprint() instead).
 */
export function redactPreview(value) {
  const s = String(value);
  if (s.length <= 10) return "•".repeat(Math.min(s.length, 8));
  return `${s.slice(0, 2)}•••${s.slice(-2)}`;
}

export const ROTATION_PLAYBOOKS = {
  anthropic_key: {
    provider: "Anthropic",
    severity: "critical",
    action: "Revoke the exposed Anthropic API key, issue a replacement key, and review recent usage logs.",
    actionKo: "노출된 Anthropic API 키를 즉시 폐기하고 새 키를 발급한 뒤 최근 사용 로그를 점검하세요.",
    revokeUrl: "https://console.anthropic.com/settings/keys",
  },
  openrouter_key: {
    provider: "OpenRouter",
    severity: "critical",
    action: "Delete the exposed OpenRouter API key immediately and inspect recent credit usage.",
    actionKo: "OpenRouter 설정에서 노출된 API 키를 즉시 삭제하고 크레딧 사용 내역을 점검하세요.",
    revokeUrl: "https://openrouter.ai/settings/keys",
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
  huggingface_token: {
    provider: "Hugging Face",
    severity: "high",
    action: "Revoke the exposed Hugging Face access token and inspect Inference/Repo activity.",
    actionKo: "노출된 Hugging Face 액세스 토큰을 폐기하고 모델/저장소 활동 로그를 확인하세요.",
    revokeUrl: "https://huggingface.co/settings/tokens",
  },
  groq_key: {
    provider: "Groq",
    severity: "high",
    action: "Revoke the exposed Groq API key and create a replacement key.",
    actionKo: "노출된 Groq API 키를 폐기하고 새 키를 발급하세요.",
    revokeUrl: "https://console.groq.com/keys",
  },
  xai_key: {
    provider: "xAI",
    severity: "high",
    action: "Delete the exposed xAI API key and check usage limits.",
    actionKo: "노출된 xAI API 키를 삭제하고 사용량 내역을 점검하세요.",
    revokeUrl: "https://console.x.ai/",
  },
  replicate_token: {
    provider: "Replicate",
    severity: "high",
    action: "Revoke the exposed Replicate API token and check billing activity.",
    actionKo: "노출된 Replicate API 토큰을 폐기하고 과금 내역을 확인하세요.",
    revokeUrl: "https://replicate.com/account/api-tokens",
  },
  perplexity_key: {
    provider: "Perplexity",
    severity: "high",
    action: "Revoke the exposed Perplexity API key and reissue a replacement.",
    actionKo: "노출된 Perplexity API 키를 폐기하고 재발급하세요.",
    revokeUrl: "https://www.perplexity.ai/settings/api",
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
    action: "Revoke the exposed Classic or Fine-Grained PAT (/settings/personal-access-tokens) and inspect audit logs.",
    actionKo: "노출된 GitHub PAT(Classic 또는 Fine-Grained: /settings/personal-access-tokens)를 즉시 폐기하고 감사 로그를 확인하세요.",
    revokeUrl: "https://github.com/settings/tokens",
  },
  gitlab_token: {
    provider: "GitLab",
    severity: "critical",
    action: "Revoke the exposed GitLab Personal Access Token immediately and audit project activity.",
    actionKo: "노출된 GitLab PAT를 즉시 폐기하고 프로젝트 활동 로그를 확인하세요.",
    revokeUrl: "https://gitlab.com/-/user_settings/personal_access_tokens",
  },
  stripe_key: {
    provider: "Stripe",
    severity: "critical",
    action: "Roll the exposed Stripe API key or webhook signing secret immediately in the Stripe Dashboard.",
    actionKo: "Stripe 대시보드에서 노출된 API 키 또는 웹훅 시크릿을 즉시 롤링(교체)하세요.",
    revokeUrl: "https://dashboard.stripe.com/apikeys",
  },
  toss_key: {
    provider: "Toss Payments (토스페이먼츠)",
    severity: "critical",
    action: "Reissue the exposed Toss Payments secret key immediately in the Developers Console and check payment logs.",
    actionKo: "토스페이먼츠 개발자센터에서 노출된 시크릿 키를 즉시 재발급하고 결제 승인 로그를 점검하세요.",
    revokeUrl: "https://developers.tosspayments.com/",
  },
  slack_token: {
    provider: "Slack",
    severity: "high",
    action: "Revoke and reinstall/regenerate the Slack bot/app/user token in Slack App settings.",
    actionKo: "Slack 앱 설정에서 노출된 봇/앱/사용자 토큰을 폐기하고 재발급하세요.",
    revokeUrl: "https://api.slack.com/apps",
  },
  webhook_url: {
    provider: "Incoming Webhook (Slack / Discord)",
    severity: "high",
    action: "Delete and recreate the exposed webhook URL immediately to prevent unauthorized channel spoofing.",
    actionKo: "노출된 웹훅 URL을 즉시 삭제·재생성해 외부의 무단 메시지 발송을 차단하세요.",
    revokeUrl: null,
  },
  npm_token: {
    provider: "npm Registry",
    severity: "critical",
    action: "Revoke the exposed npm access token and check published package versions for unauthorized releases.",
    actionKo: "노출된 npm 액세스 토큰을 폐기하고 무단 패키지 배포 여부를 즉시 점검하세요.",
    revokeUrl: "https://www.npmjs.com/settings/tokens",
  },
  pypi_token: {
    provider: "PyPI",
    severity: "critical",
    action: "Remove the exposed PyPI API token and audit recent package uploads.",
    actionKo: "노출된 PyPI API 토큰을 삭제하고 최근 패키지 업로드 기록을 점검하세요.",
    revokeUrl: "https://pypi.org/manage/account/#api-tokens",
  },
  docker_pat: {
    provider: "Docker Hub",
    severity: "high",
    action: "Revoke the exposed Docker Personal Access Token in Account Security settings.",
    actionKo: "Docker Hub 보안 설정에서 노출된 PAT를 즉시 폐기하세요.",
    revokeUrl: "https://hub.docker.com/settings/security",
  },
  google_oauth_secret: {
    provider: "Google OAuth",
    severity: "critical",
    action: "Reset the exposed OAuth client secret or revoke active OAuth access tokens in Google Cloud Console.",
    actionKo: "Google Cloud 콘솔에서 OAuth 클라이언트 시크릿을 재설정하거나 액세스 토큰을 폐기하세요.",
    revokeUrl: "https://console.cloud.google.com/apis/credentials",
  },
  supabase_token: {
    provider: "Supabase",
    severity: "critical",
    action: "Revoke the exposed Supabase personal access token immediately.",
    actionKo: "노출된 Supabase 액세스 토큰을 즉시 폐기하세요.",
    revokeUrl: "https://supabase.com/dashboard/account/tokens",
  },
  sendgrid_key: {
    provider: "SendGrid",
    severity: "high",
    action: "Delete the exposed SendGrid API key and inspect mail send logs for spam abuse.",
    actionKo: "노출된 SendGrid API 키를 삭제하고 무단 메일 발송 로그를 확인하세요.",
    revokeUrl: "https://app.sendgrid.com/settings/api_keys",
  },
  notion_token: {
    provider: "Notion",
    severity: "high",
    action: "Refresh the Notion integration secret in My Integrations.",
    actionKo: "Notion My Integrations에서 노출된 시크릿을 즉시 재발급하세요.",
    revokeUrl: "https://www.notion.so/my-integrations",
  },
  linear_key: {
    provider: "Linear",
    severity: "high",
    action: "Revoke the exposed Linear Personal API key in Security & Access settings.",
    actionKo: "Linear Security & Access 설정에서 노출된 API 키를 폐기하세요.",
    revokeUrl: "https://linear.app/settings/account/security",
  },
  telegram_bot_token: {
    provider: "Telegram Bot",
    severity: "high",
    action: "Revoke the exposed bot token immediately via @BotFather (/revoke) and update your deployment.",
    actionKo: "텔레그램 @BotFather에서 `/revoke` 명령으로 봇 토큰을 즉시 재발급하세요.",
    revokeUrl: null,
  },
  azure_account_key: {
    provider: "Azure Storage",
    severity: "critical",
    action: "Regenerate the compromised Azure Storage Account Key in Azure Portal and update app configs.",
    actionKo: "Azure Portal에서 노출된 Storage Account Key를 즉시 재발급하고 설정을 교체하세요.",
    revokeUrl: "https://portal.azure.com/",
  },
  db_connection_uri: {
    provider: "Database / Auth URI Credentials",
    severity: "critical",
    action: "Rotate the database/service password immediately, update deployed secrets, and check access logs.",
    actionKo: "DB/서비스 계정 비밀번호를 즉시 변경하고 배포 환경변수를 갱신한 뒤 접속 로그를 확인하세요.",
    revokeUrl: null,
  },
  pem_private_key: {
    provider: "Private Key (PEM / PGP / SSH / TLS)",
    severity: "critical",
    action: "Revoke the compromised certificate/PGP key or remove the public key from authorized_keys, then generate a fresh keypair.",
    actionKo: "노출된 인증서/PGP 키를 폐기하거나 authorized_keys에서 공개키를 제거한 뒤 새 키쌍을 생성하세요.",
    revokeUrl: null,
  },
  putty_private_key: {
    provider: "PuTTY Private Key (.ppk)",
    severity: "critical",
    action: "Remove the corresponding public key from all servers and generate a new SSH keypair.",
    actionKo: "모든 서버에서 해당 공개키를 제거하고 새 SSH 키쌍을 생성하세요.",
    revokeUrl: null,
  },
  age_secret_key: {
    provider: "age Encryption Secret Key",
    severity: "critical",
    action: "Generate a new age identity keypair and re-encrypt all ciphertexts/SOPS files encrypted to the old key.",
    actionKo: "새 age 키쌍을 생성하고 기존 키로 암호화된 파일·SOPS 시크릿을 재암호화하세요.",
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
    provider: "HTTP Auth / Bearer / Basic Credential",
    severity: "high",
    action: "Revoke the exposed Bearer/Basic credential in the upstream service and reissue a new token.",
    actionKo: "노출된 Bearer/Basic 인증 정보를 해당 서비스에서 폐기하고 재발급하세요.",
    revokeUrl: null,
  },
  http_secret_header: {
    provider: "HTTP API-Key / Session Cookie",
    severity: "high",
    action: "Invalidate the exposed session cookie or rotate the X-API-Key credential immediately.",
    actionKo: "노출된 세션 쿠키를 만료시키거나 X-API-Key를 즉시 교체하세요.",
    revokeUrl: null,
  },
  url_query_secret: {
    provider: "URL Query Parameter Secret",
    severity: "high",
    action: "Revoke the signed URL / query token immediately and move credentials out of URLs into headers.",
    actionKo: "URL 쿼리에 노출된 토큰/서명을 즉시 폐기하고 향후 헤더 방식으로 전환하세요.",
    revokeUrl: null,
  },
  cli_credential_flag: {
    provider: "CLI / .npmrc Credential",
    severity: "high",
    action: "Rotate the exposed CLI password, curl basic credential, or .npmrc _authToken immediately.",
    actionKo: "CLI 인자(curl -u / --password) 또는 .npmrc _authToken으로 노출된 자격증명을 즉시 교체하세요.",
    revokeUrl: null,
  },
  env_assignment: {
    provider: "Application .env / Config Secret",
    severity: "high",
    action: "Rotate the exposed secret value in your secret manager/hosting provider and redeploy.",
    actionKo: "시크릿 매니저/호스팅 환경에서 노출된 비밀값을 교체하고 재배포하세요.",
    revokeUrl: null,
  },
  credit_card: {
    provider: "Payment Card Number (PCI)",
    severity: "high",
    action: "If a live card number was exposed, freeze/reissue the card with the issuer and review recent charges.",
    actionKo: "실제 카드번호가 노출되었다면 즉시 카드사에 분실/재발급을 요청하고 승인 내역을 점검하세요.",
    revokeUrl: null,
  },
  kr_rrn: {
    provider: "Korean Resident Registration Number (고유식별정보)",
    severity: "high",
    action: "Follow internal privacy incident response and verify statutory breach notification obligations (PIPA).",
    actionKo: "개인정보보호법(PIPA)상 고유식별정보 유출 대응 절차(내부 보고 및 법정 통지/신고 기한 확인)를 즉시 검토하세요.",
    revokeUrl: "https://privacy.go.kr/",
  },
  kr_phone: {
    provider: "Personal Phone Number (PII)",
    severity: "medium",
    action: "Log the PII disclosure incident and verify whether customer notification is required under your privacy policy.",
    actionKo: "개인정보 노출 이력을 기록하고 개인정보 처리방침 및 사내 보안 정책상 통지 대상인지 확인하세요.",
    revokeUrl: null,
  },
  email: {
    provider: "Personal / Customer Email (PII)",
    severity: "medium",
    action: "Confirm whether the exposed email constitutes customer PII requiring incident logging.",
    actionKo: "노출된 이메일이 고객 개인정보에 해당하는지 확인하고 필요 시 보안 사고 이력에 기록하세요.",
    revokeUrl: null,
  },
};

const RESIDUAL_PREFIX_CHECKS = [
  { id: "anthropic_key", label: "sk-ant-", regex: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{6,}/g },
  { id: "openrouter_key", label: "sk-or-v1-", regex: /(?<![A-Za-z0-9_-])sk-or-v1-[a-fA-F0-9]{12,}/g },
  { id: "stripe_key", label: "sk_live_/rk_live_/whsec_", regex: /(?<![A-Za-z0-9_-])(?:(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{8,}|whsec_[0-9a-zA-Z]{8,})/g },
  { id: "toss_key", label: "live_sk_/live_gsk_", regex: /(?<![A-Za-z0-9_-])(?:live|test)_(?:g?sk|ck)_[A-Za-z0-9_]{8,}/g },
  { id: "openai_key", label: "sk-", regex: /(?<![A-Za-z0-9_-])sk-(?!ant-|or-v1-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{12,}/g },
  { id: "huggingface_token", label: "hf_", regex: /(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{15,}/g },
  { id: "groq_key", label: "gsk_", regex: /(?<![A-Za-z0-9_-])gsk_[A-Za-z0-9]{15,}/g },
  { id: "xai_key", label: "xai-", regex: /(?<![A-Za-z0-9_-])xai-[A-Za-z0-9]{15,}/g },
  { id: "aws_access_key", label: "AKIA/ASIA", regex: /(?<![A-Za-z0-9_-])(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{10,}/g },
  { id: "github_token", label: "ghp_/github_pat_", regex: /(?<![A-Za-z0-9_-])(?:ghp_|github_pat_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{10,}/g },
  { id: "gitlab_token", label: "glpat-", regex: /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{10,}/g },
  { id: "npm_token", label: "npm_", regex: /(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{15,}/g },
  { id: "pypi_token", label: "pypi-AgE", regex: /(?<![A-Za-z0-9_-])pypi-AgE[A-Za-z0-9_-]{15,}/g },
  { id: "docker_pat", label: "dckr_pat_", regex: /(?<![A-Za-z0-9_-])dckr_pat_[A-Za-z0-9_-]{12,}/g },
  { id: "google_api_key", label: "AIza", regex: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{15,}/g },
  { id: "google_oauth_secret", label: "GOCSPX-/ya29.", regex: /(?<![A-Za-z0-9_-])(?:GOCSPX-[A-Za-z0-9_-]{12,}|ya29\.[A-Za-z0-9._-]{20,})/g },
  { id: "jwt_token", label: "eyJ (JWT)", regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}/g },
  { id: "pem_private_key", label: "PEM/PGP PRIVATE KEY", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g },
  { id: "putty_private_key", label: "PuTTY-User-Key-File", regex: /PuTTY-User-Key-File-\d+:/g },
  { id: "age_secret_key", label: "AGE-SECRET-KEY-1", regex: /(?<![A-Za-z0-9_-])AGE-SECRET-KEY-1[A-Z0-9]{20,}/g },
  { id: "slack_token", label: "xox*-/xapp- (Slack)", regex: /(?<![A-Za-z0-9_-])(?:xox[baprs]-[0-9A-Za-z-]{8,}|xapp-\d-[A-Za-z0-9-]{12,})/g },
  { id: "webhook_url", label: "Slack/Discord Webhook", regex: /https:\/\/(?:hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/|discord(?:app)?\.com\/api\/webhooks\/\d+\/)/g },
];

/**
 * Second-layer literal-prefix audit over the final text about to be sent to an LLM.
 * Uses non-overlapping span matching (longest match wins) and honors optional allowlist / inline allow comments.
 */
export function scanResidualLeaks(text, options = {}) {
  const input = String(text ?? "");
  const allowlistSet = new Set((options.allowlist || []).map((s) => String(s).trim()).filter(Boolean));
  const honorAllowComments = Boolean(options.honorAllowComments);

  const lineStarts = honorAllowComments ? buildLineIndex(input) : null;
  const allowedLines = new Set();
  if (honorAllowComments && /redactloop:allow/i.test(input)) {
    const lines = input.split("\n");
    for (let i = 0; i < lines.length; i++) {
      if (/(?:#|\/\/|\/\*)[ \t]*redactloop:allow\b/i.test(lines[i])) {
        allowedLines.add(i + 1);
      }
    }
  }

  const isAllowedSpan = (matchedText, startOffset) => {
    if (allowedLines.size > 0 && allowedLines.has(offsetToLineCol(lineStarts, startOffset).line)) {
      return true;
    }
    if (allowlistSet.size > 0) {
      if (allowlistSet.has(matchedText)) return true;
      for (const allowed of allowlistSet) {
        if (allowed.length >= matchedText.length && allowed.includes(matchedText)) {
          // Verify the allowlisted value actually sits at this position in input
          const windowStart = Math.max(0, startOffset - allowed.length);
          const windowEnd = Math.min(input.length, startOffset + matchedText.length + allowed.length);
          if (input.slice(windowStart, windowEnd).includes(allowed)) return true;
        }
      }
    }
    return false;
  };

  const spans = [];
  RESIDUAL_PREFIX_CHECKS.forEach((check, priority) => {
    const re = new RegExp(check.regex.source, check.regex.flags);
    let m;
    while ((m = re.exec(input)) !== null) {
      if (!m[0]) {
        if (re.lastIndex === m.index) re.lastIndex++;
        continue;
      }
      if (isAllowedSpan(m[0], m.index)) continue;
      spans.push({
        start: m.index,
        end: m.index + m[0].length,
        check,
        priority,
      });
    }
  });

  // Also run the exact URI auth parser so passwords with `@`, `:`, or `/` never escape residual audit,
  // while properly masked `{{DB_PASSWORD_1}}` tokens are recognized as clean!
  const uriCheck = { id: "db_connection_uri", label: "DB/Auth URI credentials" };
  const uriRe = new RegExp(URI_SCHEME_CANDIDATE_RE.source, URI_SCHEME_CANDIDATE_RE.flags);
  let um;
  while ((um = uriRe.exec(input)) !== null) {
    const parsed = parseUriAuthToken(um[0]);
    if (!parsed) continue;
    if (TOKEN_EXACT_RE.test(parsed.pass)) continue;
    if (isAllowedSpan(um[0], um.index) || isAllowedSpan(parsed.pass, um.index + parsed.passOffsetInFull)) continue;
    spans.push({
      start: um.index,
      end: um.index + um[0].length,
      check: uriCheck,
      priority: RESIDUAL_PREFIX_CHECKS.length,
    });
  }

  spans.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start) || a.priority - b.priority);

  const accepted = [];
  let cursor = 0;
  for (const s of spans) {
    if (s.start < cursor) continue;
    accepted.push(s);
    cursor = s.end;
  }

  const byId = new Map();
  for (const s of accepted) {
    const { check } = s;
    if (!byId.has(check.id)) {
      const playbook = ROTATION_PLAYBOOKS[check.id] || null;
      byId.set(check.id, {
        id: check.id,
        label: check.label,
        count: 0,
        provider: playbook?.provider || check.label,
        severity: playbook?.severity || "high",
        action: playbook?.action || "Rotate this credential immediately.",
        actionKo: playbook?.actionKo || "해당 인증 정보를 즉시 재발급(로테이션)하세요.",
        revokeUrl: playbook?.revokeUrl || null,
      });
    }
    byId.get(check.id).count += 1;
  }

  const hits = Array.from(byId.values());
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
    const isCustom = typeof id === "string" && id.startsWith("custom_");
    const playbook =
      ROTATION_PLAYBOOKS[id] ||
      (isCustom
        ? {
            provider: `Custom Secret (${id.slice(7)})`,
            severity: "high",
            action: "Rotate or invalidate the exposed custom internal credential/identifier per internal security policy.",
            actionKo: "노출된 사용자 정의 내부 시크릿/식별자를 사내 보안 정책에 따라 즉시 폐기·교체하세요.",
            revokeUrl: null,
          }
        : null);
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
    // Scan only the masked remainder so already-attributed findings are never double-counted
    const residual = scanResidualLeaks(masked.maskedText);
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
          "## 교체 / 대응 체크리스트",
        ]
      : [
          `# Secret Rotation Incident Ticket (RedactLoop v${REDACTLOOP_VERSION})`,
          `- Generated: ${timestamp}`,
          `- Rule: Once a live secret leaves your machine (e.g., pasted into an external LLM prompt), redaction cannot undo exposure — treat it as a rotation ticket.`,
          `- Safe to file: Contains zero raw secret values.`,
          "",
          "## Rotation & Response Checklist",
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
        : "- [ ] After rotating credentials, removed any exported local vault (`redactloop wipe` or browser vault clear)."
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
// v2 envelope: 600,000 iterations (OWASP 2023), explicit iterations field,
// AES-GCM AAD header binding, Unicode NFC normalization (KR macOS/Windows parity).
// Backward-compatible decryption for v1 envelopes (120,000 iterations, no AAD).
// ============================================================================

export const ENCRYPTED_VAULT_FORMAT_V1 = "redactloop-encrypted-vault-v1";
export const ENCRYPTED_VAULT_FORMAT = "redactloop-encrypted-vault-v2";
export const VAULT_KDF_ITERATIONS = 600000;
const VAULT_KDF_ITERATIONS_V1 = 120000;
const MIN_KDF_ITERATIONS = 100000;
const MAX_KDF_ITERATIONS = 5000000;

function getSubtleCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error(
      "Web Crypto API (crypto.subtle) is unavailable in this environment (HTTPS, localhost, file://, or Node.js 20+ required)."
    );
  }
  return c;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof b64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length === 0) {
    throw new Error("Invalid base64 encoding in encrypted vault.");
  }
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function buildVaultAad(format, kdf, iterations, cipher) {
  return new TextEncoder().encode(`${format}|${kdf}|${iterations}|${cipher}`);
}

async function deriveVaultAesKey(passphrase, salt, iterations) {
  const c = getSubtleCrypto();
  const enc = new TextEncoder();
  const baseKey = await c.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return c.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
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
      !Array.isArray(obj) &&
      (obj.format === ENCRYPTED_VAULT_FORMAT || obj.format === ENCRYPTED_VAULT_FORMAT_V1) &&
      typeof obj.salt === "string" &&
      typeof obj.iv === "string" &&
      typeof obj.ciphertext === "string"
  );
}

/**
 * Encrypt a RedactLoop vault object with PBKDF2-SHA256 (600,000 iter) + AES-256-GCM + AAD.
 */
export async function encryptVault(vault, passphrase, opts = {}) {
  const rawPass = String(passphrase ?? "");
  if (!rawPass.trim()) {
    throw new Error("Passphrase is required to encrypt vault.");
  }
  const pass = rawPass.normalize("NFC");
  const iterations = Number.isInteger(opts.iterations) ? opts.iterations : VAULT_KDF_ITERATIONS;
  if (iterations < MIN_KDF_ITERATIONS || iterations > MAX_KDF_ITERATIONS) {
    throw new Error(`PBKDF2 iterations must be between ${MIN_KDF_ITERATIONS} and ${MAX_KDF_ITERATIONS}.`);
  }

  const c = getSubtleCrypto();
  const salt = c.getRandomValues(new Uint8Array(16));
  const iv = c.getRandomValues(new Uint8Array(12));
  const kdf = "PBKDF2-SHA256";
  const cipher = "AES-256-GCM";
  const key = await deriveVaultAesKey(pass, salt, iterations);
  const cleanVault = createVault(vault);
  const plaintext = new TextEncoder().encode(
    JSON.stringify({
      version: cleanVault.version,
      nonce: cleanVault.nonce,
      tokenToValue: { ...cleanVault.tokenToValue },
      valueToToken: { ...cleanVault.valueToToken },
      counters: { ...cleanVault.counters },
    })
  );
  const additionalData = buildVaultAad(ENCRYPTED_VAULT_FORMAT, kdf, iterations, cipher);
  const cipherBuf = await c.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plaintext);
  return {
    format: ENCRYPTED_VAULT_FORMAT,
    kdf,
    iterations,
    cipher,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
  };
}

async function tryDecryptOnce(c, pass, salt, iv, ciphertext, iterations, additionalData) {
  const key = await deriveVaultAesKey(pass, salt, iterations);
  const params = additionalData ? { name: "AES-GCM", iv, additionalData } : { name: "AES-GCM", iv };
  return c.subtle.decrypt(params, key, ciphertext);
}

/**
 * Decrypt a v2 (or legacy v1) encrypted RedactLoop vault envelope back into a schema-validated vault object.
 */
export async function decryptVault(envelope, passphrase) {
  if (!isEncryptedVault(envelope)) {
    throw new Error("Invalid encrypted vault format.");
  }
  const rawPass = String(passphrase ?? "");
  if (!rawPass.trim()) {
    throw new Error("Passphrase is required to decrypt vault.");
  }

  const c = getSubtleCrypto();
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const ciphertext = base64ToBytes(envelope.ciphertext);
  if (salt.length < 16 || iv.length !== 12 || ciphertext.length < 16) {
    throw new Error("Corrupted or tampered encrypted vault parameters.");
  }

  const isV2 = envelope.format === ENCRYPTED_VAULT_FORMAT;
  let iterations;
  let additionalData = null;

  if (isV2) {
    if (envelope.kdf !== "PBKDF2-SHA256" || envelope.cipher !== "AES-256-GCM") {
      throw new Error("Unsupported vault encryption algorithm.");
    }
    iterations = envelope.iterations;
    if (!Number.isInteger(iterations) || iterations < MIN_KDF_ITERATIONS || iterations > MAX_KDF_ITERATIONS) {
      throw new Error("Invalid PBKDF2 iteration count in encrypted vault.");
    }
    additionalData = buildVaultAad(envelope.format, envelope.kdf, iterations, envelope.cipher);
  } else {
    iterations = VAULT_KDF_ITERATIONS_V1;
  }

  const nfcPass = rawPass.normalize("NFC");
  let plainBuf;
  try {
    plainBuf = await tryDecryptOnce(c, nfcPass, salt, iv, ciphertext, iterations, additionalData);
  } catch {
    // Backward compatibility for v1 vaults encrypted with NFD passphrases on macOS
    if (!isV2 && rawPass !== nfcPass) {
      try {
        plainBuf = await tryDecryptOnce(c, rawPass, salt, iv, ciphertext, iterations, additionalData);
      } catch {
        throw new Error("Decryption failed: wrong passphrase or tampered vault file.");
      }
    } else {
      throw new Error("Decryption failed: wrong passphrase or tampered vault file.");
    }
  }

  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plainBuf));
  } catch {
    throw new Error("Decryption produced invalid JSON payload.");
  }
  return validateVaultSchema(parsed);
}
