// ScrubGate detection & redaction engine.
// 100% deterministic, zero LLM cost. Detects 55+ secret formats and validated PII,
// replaces matches with typed placeholders, and (optionally) produces an AES-GCM
// encrypted restore token whose key is returned only to the caller.

export const PRESETS = ["all", "secrets_only", "pii_only", "hipaa", "gdpr", "pci"];
export const MAX_TEXT_CHARS = 200000;

// group: "secret" | "pii"
// placeholder: typed placeholder prefix
const P = (id, group, placeholder, category, severity, re, validate, flags) => ({ id, group, placeholder, category, severity, re, validate, flags });

// ---------------- validators ----------------

export function luhnValid(num) {
  const d = num.replace(/\D/g, "");
  if (d.length < 13 || d.length > 19) return false;
  if (/^(\d)\1+$/.test(d)) return false;
  let sum = 0, alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function cardBrandOk(num) {
  const d = num.replace(/\D/g, "");
  // Known IIN ranges keep false positives low.
  if (/^4/.test(d)) return d.length === 13 || d.length === 16 || d.length === 19;
  if (/^(5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720))/.test(d)) return d.length === 16;
  if (/^3[47]/.test(d)) return d.length === 15;
  if (/^(6011|65|64[4-9]|622)/.test(d)) return d.length === 16 || d.length === 19;
  if (/^3(0[0-5]|[68])/.test(d)) return d.length === 14;
  if (/^35(2[89]|[3-8]\d)/.test(d)) return d.length >= 16 && d.length <= 19;
  return false;
}

function ssnValid(s) {
  const d = s.replace(/\D/g, "");
  if (d.length !== 9) return false;
  const area = d.slice(0, 3), group = d.slice(3, 5), serial = d.slice(5);
  if (area === "000" || area === "666" || area[0] === "9") return false;
  if (group === "00" || serial === "0000") return false;
  return true;
}

const IBAN_LENGTHS = { AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BE: 16, BA: 20, BR: 29, BG: 22, CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28, EE: 20, FO: 18, FI: 18, FR: 27, GE: 22, DE: 22, GI: 23, GR: 27, GL: 18, GT: 28, HU: 28, IS: 26, IE: 22, IL: 23, IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30, LV: 21, LB: 28, LI: 21, LT: 20, LU: 20, MK: 19, MT: 31, MR: 27, MU: 30, MC: 27, MD: 24, ME: 22, NL: 18, NO: 15, PK: 24, PS: 29, PL: 28, PT: 25, QA: 29, RO: 24, SM: 27, SA: 24, RS: 22, SK: 24, SI: 19, ES: 24, SE: 24, CH: 21, TN: 24, TR: 26, AE: 23, GB: 22, VG: 24 };

export function ibanValid(s) {
  const v = s.replace(/\s/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(v)) return false;
  const want = IBAN_LENGTHS[v.slice(0, 2)];
  if (!want || v.length !== want) return false;
  const rearr = v.slice(4) + v.slice(0, 4);
  let rem = 0;
  for (const ch of rearr) {
    const part = /\d/.test(ch) ? ch : String(ch.charCodeAt(0) - 55);
    for (const c of part) rem = (rem * 10 + (c.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}

function ipv4Valid(s) {
  const parts = s.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && !(p.length > 1 && p[0] === "0"));
}

function ipv6Valid(s) {
  if (!s.includes(":")) return false;
  if ((s.match(/::/g) || []).length > 1) return false;
  const groups = s.split(":");
  if (!s.includes("::") && groups.length !== 8) return false;
  if (groups.length > 8) return false;
  let hexGroups = 0;
  for (const g of groups) {
    if (g === "") continue;
    if (g.includes(".")) { if (!ipv4Valid(g)) return false; hexGroups += 2; continue; }
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return false;
    hexGroups++;
  }
  // Avoid matching plain times like 12:30:45 (need at least 3 hex groups or ::)
  if (!s.includes("::") && hexGroups < 8) return false;
  if (s.includes("::") && hexGroups < 2 && !/^(::1|::)$/.test(s)) return false;
  return true;
}

function phoneValid(s) {
  const d = s.replace(/\D/g, "");
  if (d.length < 10 || d.length > 15) return false;
  if (/^(\d)\1+$/.test(d)) return false;
  return true;
}

function jwtValid(s) {
  try {
    const h = s.split(".")[0].replace(/-/g, "+").replace(/_/g, "/");
    const json = JSON.parse(atob(h + "=".repeat((4 - (h.length % 4)) % 4)));
    return json && typeof json === "object" && (json.alg || json.typ);
  } catch { return false; }
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58DecodeLen(s) {
  let bytes = [0];
  for (const ch of s) {
    const v = B58.indexOf(ch);
    if (v < 0) return -1;
    let carry = v;
    for (let j = 0; j < bytes.length; j++) { carry += bytes[j] * 58; bytes[j] = carry & 0xff; carry >>= 8; }
    while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  let zeros = 0;
  for (const ch of s) { if (ch === "1") zeros++; else break; }
  return bytes.length + zeros - (bytes.length === 1 && bytes[0] === 0 ? 1 : 0);
}

function solanaKeyValid(s) {
  if (!/[a-z]/.test(s) || !/[A-Z]/.test(s) || !/\d/.test(s)) return false;
  return base58DecodeLen(s) === 64;
}

function entropyOk(s) {
  // Require a mix so dictionary words / placeholders are not flagged.
  return /\d/.test(s) && /[a-zA-Z]/.test(s);
}

// ---------------- secret patterns ----------------
// Order matters only for documentation; overlap resolution uses position + length.

export const SECRET_PATTERNS = [
  P("pem_private_key", "secret", "PRIVATE_KEY", "private_key", "critical", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g),
  P("aws_access_key_id", "secret", "AWS_KEY", "cloud_credential", "high", /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g),
  P("aws_secret_access_key", "secret", "AWS_SECRET", "cloud_credential", "critical", /(?:aws_secret_access_key|aws_secret|AWS_SECRET_ACCESS_KEY|secretAccessKey)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/g, entropyOk, 1),
  P("stripe_secret_key_live", "secret", "STRIPE_KEY", "payment_credential", "critical", /\bsk_live_[0-9a-zA-Z]{16,}\b/g),
  P("stripe_secret_key_test", "secret", "STRIPE_KEY", "payment_credential", "high", /\bsk_test_[0-9a-zA-Z]{16,}\b/g),
  P("stripe_restricted_key_live", "secret", "STRIPE_KEY", "payment_credential", "critical", /\brk_live_[0-9a-zA-Z]{16,}\b/g),
  P("stripe_restricted_key_test", "secret", "STRIPE_KEY", "payment_credential", "high", /\brk_test_[0-9a-zA-Z]{16,}\b/g),
  P("stripe_publishable_key", "secret", "STRIPE_KEY", "payment_credential", "low", /\bpk_(?:live|test)_[0-9a-zA-Z]{16,}\b/g),
  P("stripe_webhook_secret", "secret", "STRIPE_WEBHOOK_SECRET", "payment_credential", "high", /\bwhsec_[0-9a-zA-Z]{16,}\b/g),
  P("github_pat_classic", "secret", "GITHUB_TOKEN", "source_control_token", "critical", /\bghp_[0-9A-Za-z]{36,}\b/g),
  P("github_oauth_token", "secret", "GITHUB_TOKEN", "source_control_token", "critical", /\bgho_[0-9A-Za-z]{36,}\b/g),
  P("github_app_user_token", "secret", "GITHUB_TOKEN", "source_control_token", "critical", /\bghu_[0-9A-Za-z]{36,}\b/g),
  P("github_app_server_token", "secret", "GITHUB_TOKEN", "source_control_token", "critical", /\bghs_[0-9A-Za-z]{36,}\b/g),
  P("github_refresh_token", "secret", "GITHUB_TOKEN", "source_control_token", "high", /\bghr_[0-9A-Za-z]{36,}\b/g),
  P("github_fine_grained_pat", "secret", "GITHUB_TOKEN", "source_control_token", "critical", /\bgithub_pat_[0-9A-Za-z_]{22,}\b/g),
  P("gitlab_pat", "secret", "GITLAB_TOKEN", "source_control_token", "critical", /\bglpat-[0-9A-Za-z_-]{20}\b/g),
  P("anthropic_api_key", "secret", "ANTHROPIC_KEY", "ai_api_key", "critical", /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g),
  P("openai_api_key", "secret", "OPENAI_KEY", "ai_api_key", "critical", /\bsk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{40,}\b/g),
  P("xai_api_key", "secret", "XAI_KEY", "ai_api_key", "critical", /\bxai-[A-Za-z0-9]{40,}\b/g),
  P("groq_api_key", "secret", "GROQ_KEY", "ai_api_key", "critical", /\bgsk_[A-Za-z0-9]{40,}\b/g),
  P("huggingface_token", "secret", "HF_TOKEN", "ai_api_key", "high", /\bhf_[A-Za-z0-9]{34,}\b/g),
  P("replicate_token", "secret", "REPLICATE_TOKEN", "ai_api_key", "high", /\br8_[A-Za-z0-9]{37}\b/g),
  P("slack_bot_token", "secret", "SLACK_TOKEN", "chat_token", "critical", /\bxoxb-[0-9A-Za-z-]{10,}\b/g),
  P("slack_user_token", "secret", "SLACK_TOKEN", "chat_token", "critical", /\bxoxp-[0-9A-Za-z-]{10,}\b/g),
  P("slack_app_token", "secret", "SLACK_TOKEN", "chat_token", "high", /\bxapp-[0-9]-[A-Za-z0-9-]{10,}\b/g),
  P("slack_refresh_token", "secret", "SLACK_TOKEN", "chat_token", "high", /\bxoxe(?:\.xox[pb])?-[0-9A-Za-z-]{10,}\b/g),
  P("slack_webhook_url", "secret", "SLACK_WEBHOOK", "chat_token", "high", /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/_-]+(?:\/[A-Za-z0-9+/_-]+)*/g),
  P("discord_bot_token", "secret", "DISCORD_TOKEN", "chat_token", "critical", /\b[MNO][A-Za-z\d_-]{23,28}\.[\w-]{6}\.[\w-]{27,}\b/g),
  P("discord_webhook_url", "secret", "DISCORD_WEBHOOK", "chat_token", "high", /https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[\w-]{60,}/g),
  P("telegram_bot_token", "secret", "TELEGRAM_TOKEN", "chat_token", "critical", /\b\d{8,10}:AA[A-Za-z0-9_-]{32,}\b/g),
  P("google_api_key", "secret", "GOOGLE_KEY", "cloud_credential", "high", /\bAIza[0-9A-Za-z_-]{35}\b/g),
  P("google_oauth_access_token", "secret", "GOOGLE_TOKEN", "oauth_token", "high", /\bya29\.[0-9A-Za-z_-]{20,}\b/g),
  P("google_oauth_refresh_token", "secret", "GOOGLE_TOKEN", "oauth_token", "critical", /\b1\/\/[0-9A-Za-z_-]{40,}\b/g),
  P("google_oauth_client_secret", "secret", "GOOGLE_SECRET", "oauth_token", "high", /\bGOCSPX-[0-9A-Za-z_-]{28}\b/g),
  P("twilio_account_sid", "secret", "TWILIO_SID", "messaging_credential", "medium", /\bAC[0-9a-fA-F]{32}\b/g),
  P("twilio_api_key_sid", "secret", "TWILIO_KEY", "messaging_credential", "high", /\bSK[0-9a-fA-F]{32}\b/g),
  P("twilio_auth_token", "secret", "TWILIO_TOKEN", "messaging_credential", "critical", /(?:twilio[_-]?auth[_-]?token|TWILIO_AUTH_TOKEN)["']?\s*[:=]\s*["']?([0-9a-f]{32})\b/gi, null, 1),
  P("sendgrid_api_key", "secret", "SENDGRID_KEY", "email_credential", "critical", /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g),
  P("mailgun_api_key", "secret", "MAILGUN_KEY", "email_credential", "critical", /\bkey-[0-9a-f]{32}\b/g),
  P("mailchimp_api_key", "secret", "MAILCHIMP_KEY", "email_credential", "high", /\b[0-9a-f]{32}-us\d{1,2}\b/g),
  P("cloudflare_api_token", "secret", "CLOUDFLARE_TOKEN", "cloud_credential", "critical", /(?:cloudflare[_-]?(?:api[_-]?)?(?:token|key)|CLOUDFLARE_API_TOKEN|CF_API_TOKEN)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{40})\b/gi, entropyOk, 1),
  P("cloudflare_origin_ca_key", "secret", "CLOUDFLARE_KEY", "cloud_credential", "high", /\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b/g),
  P("npm_token", "secret", "NPM_TOKEN", "package_registry_token", "critical", /\bnpm_[A-Za-z0-9]{36}\b/g),
  P("pypi_token", "secret", "PYPI_TOKEN", "package_registry_token", "critical", /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b/g),
  P("docker_hub_pat", "secret", "DOCKER_TOKEN", "package_registry_token", "critical", /\bdckr_pat_[A-Za-z0-9_-]{20,}\b/g),
  P("digitalocean_token", "secret", "DIGITALOCEAN_TOKEN", "cloud_credential", "critical", /\bdo[opr]_v1_[a-f0-9]{64}\b/g),
  P("shopify_token", "secret", "SHOPIFY_TOKEN", "commerce_credential", "critical", /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g),
  P("square_access_token", "secret", "SQUARE_TOKEN", "payment_credential", "critical", /\b(?:sq0atp|EAAA)-?[A-Za-z0-9_-]{22,60}\b/g, (s) => s.startsWith("sq0atp-") || s.startsWith("EAAA")),
  P("linear_api_key", "secret", "LINEAR_KEY", "saas_token", "high", /\blin_api_[A-Za-z0-9]{40}\b/g),
  P("notion_token", "secret", "NOTION_TOKEN", "saas_token", "high", /\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b/g),
  P("databricks_token", "secret", "DATABRICKS_TOKEN", "cloud_credential", "critical", /\bdapi[a-f0-9]{32}(?:-\d)?\b/g),
  P("postman_api_key", "secret", "POSTMAN_KEY", "saas_token", "high", /\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b/g),
  P("sentry_auth_token", "secret", "SENTRY_TOKEN", "saas_token", "high", /\bsntrys_eyJ[A-Za-z0-9+/=_-]{20,}\b/g),
  P("supabase_secret_key", "secret", "SUPABASE_KEY", "cloud_credential", "critical", /\b(?:sb_secret_[A-Za-z0-9_-]{20,}|sbp_[a-f0-9]{40})\b/g),
  P("age_secret_key", "secret", "PRIVATE_KEY", "private_key", "critical", /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b/g),
  P("jwt", "secret", "JWT", "auth_token", "high", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, jwtValid),
  P("bearer_auth_header", "secret", "BEARER_TOKEN", "auth_token", "high", /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})/g, (s) => entropyOk(s) && !/^\[/.test(s), 1),
  P("basic_auth_header", "secret", "BASIC_AUTH", "auth_token", "high", /\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})/g, (s) => { try { return atob(s).includes(":"); } catch { return false; } }, 1),
  P("url_embedded_credentials", "secret", "URL_CREDENTIALS", "connection_string", "critical", /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@\/"']+:[^\s@\/"']+@[^\s"'<>]+/gi),
  P("postgres_connection_string", "secret", "DB_CONNECTION", "connection_string", "critical", /\bpostgres(?:ql)?:\/\/[^\s:@\/"']+:[^\s@\/"']+@[^\s"'<>]+/gi),
  P("mysql_connection_string", "secret", "DB_CONNECTION", "connection_string", "critical", /\bmysql:\/\/[^\s:@\/"']+:[^\s@\/"']+@[^\s"'<>]+/gi),
  P("mongodb_connection_string", "secret", "DB_CONNECTION", "connection_string", "critical", /\bmongodb(?:\+srv)?:\/\/[^\s:@\/"']+:[^\s@\/"']+@[^\s"'<>]+/gi),
  P("redis_connection_string", "secret", "DB_CONNECTION", "connection_string", "critical", /\brediss?:\/\/(?:[^\s:@\/"']*)?:[^\s@\/"']+@[^\s"'<>]+/gi),
  P("amqp_connection_string", "secret", "DB_CONNECTION", "connection_string", "critical", /\bamqps?:\/\/[^\s:@\/"']+:[^\s@\/"']+@[^\s"'<>]+/gi),
  P("ethereum_private_key", "secret", "ETH_PRIVATE_KEY", "crypto_private_key", "critical", /(?:(?:eth(?:ereum)?|wallet|private[_ -]?key|privkey)[^\n]{0,30}?)\b(0x[a-fA-F0-9]{64})\b/gi, null, 1),
  P("ethereum_private_key_bare", "secret", "ETH_PRIVATE_KEY", "crypto_private_key", "critical", /(?<![a-fA-F0-9x])0x[a-fA-F0-9]{64}\b/g, (s) => /[a-f]/i.test(s) && /\d/.test(s) && /[A-F]|[a-f]/.test(s.slice(2)) && !/^0x0+$/.test(s)),
  P("solana_private_key", "secret", "SOLANA_PRIVATE_KEY", "crypto_private_key", "critical", /\b[1-9A-HJ-NP-Za-km-z]{86,90}\b/g, solanaKeyValid),
  P("generic_assigned_secret", "secret", "SECRET", "generic_secret", "high", /\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|password|passwd|pwd|auth[_-]?token|access[_-]?token|private[_-]?key)["']?\s*[:=]\s*["']([^"'\s]{8,128})["']/gi, (s) => entropyOk(s) && !/^\[?[A-Z_]+_\d+\]?$/.test(s), 1),
];

// ---------------- PII patterns ----------------

export const PII_PATTERNS = [
  P("credit_card", "pii", "CARD", "financial", "critical", /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/g, (s) => luhnValid(s) && cardBrandOk(s)),
  P("us_ssn", "pii", "SSN", "government_id", "critical", /\b\d{3}-\d{2}-\d{4}\b/g, ssnValid),
  P("us_ssn_labeled", "pii", "SSN", "government_id", "critical", /\b(?:ssn|social security(?: number| no\.?)?|social_security_number)\b[^\d\n]{0,12}(\d{9}|\d{3}[ -]\d{2}[ -]\d{4})\b/gi, ssnValid, 1),
  P("iban", "pii", "IBAN", "financial", "high", /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g, ibanValid),
  P("email", "pii", "EMAIL", "contact", "medium", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g, (s) => !/\.(?:png|jpg|jpeg|gif|svg|webp)$/i.test(s)),
  P("us_phone", "pii", "PHONE", "contact", "medium", /(?<![\w.])(?:\+?1[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w.])/g, phoneValid),
  P("intl_phone", "pii", "PHONE", "contact", "medium", /(?<![\w.])\+\d{1,3}[ .-]?\d{1,4}[ .-]?\d{2,4}[ .-]?\d{2,4}(?:[ .-]?\d{1,4})?(?![\w.])/g, phoneValid),
  P("ipv4", "pii", "IP", "network", "low", /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g, ipv4Valid),
  P("ipv6", "pii", "IP", "network", "low", /(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])/g, ipv6Valid),
  P("passport_labeled", "pii", "PASSPORT", "government_id", "high", /\bpassport(?:\s*(?:no\.?|number|num|#|id))?\s*[:#-]?\s*([A-Z]{1,2}\d{6,9}|\d{8,9}|[A-Z]\d{7}[A-Z]?)\b/gi, null, 1),
  P("us_ein", "pii", "TIN", "government_id", "medium", /\b(?:EIN|TIN|tax id(?:entification)?(?: number)?|employer identification number)\b[^\d\n]{0,10}(\d{2}-\d{7})\b/gi, null, 1),
  P("itin", "pii", "TIN", "government_id", "high", /\b9\d{2}-(?:5\d|6[0-5]|7\d|8[0-8]|9[0-2]|9[4-9])-\d{4}\b/g),
  P("us_bank_account_labeled", "pii", "BANK_ACCOUNT", "financial", "high", /\b(?:account\s*(?:no\.?|number|#)|acct\.?\s*(?:no\.?|#)?|routing\s*(?:no\.?|number|#)?|ABA)\s*[:#-]?\s*(\d{6,17})\b/gi, null, 1),
  P("date_of_birth_labeled", "pii", "DOB", "personal", "medium", /\b(?:DOB|date of birth|birth ?date|born on)\b\s*[:#-]?\s*(\d{1,2}[\/.\-]\d{1,2}[\/.\-]\d{2,4}|\d{4}-\d{2}-\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{1,2},? \d{4})\b/gi, null, 1),
  P("medical_record_number_labeled", "pii", "MRN", "health", "high", /\b(?:MRN|medical record(?: number| no\.?|#)?|patient id|health record number)\b\s*[:#-]?\s*([A-Z0-9-]{5,20})\b/gi, (s) => /\d/.test(s), 1),
  P("health_insurance_id_labeled", "pii", "HEALTH_ID", "health", "high", /\b(?:member id|subscriber id|insurance id|policy (?:no\.?|number)|medicare(?: number| id)?|medicaid(?: number| id)?|NPI)\b\s*[:#-]?\s*([A-Z0-9-]{6,20})\b/gi, (s) => /\d/.test(s), 1),
  P("drivers_license_labeled", "pii", "LICENSE", "government_id", "high", /\b(?:driver'?s? licen[cs]e|DL)\s*(?:no\.?|number|#)?\s*[:#-]?\s*([A-Z0-9-]{6,20})\b/gi, (s) => /\d/.test(s), 1),
  P("mac_address", "pii", "MAC", "network", "low", /\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b/g),
  P("crypto_wallet_eth", "pii", "WALLET", "financial", "low", /\b0x[a-fA-F0-9]{40}\b/g),
  P("street_address", "pii", "ADDRESS", "location", "medium", /\b\d{1,6}\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Parkway|Pkwy)\b\.?(?:\s+(?:Apt|Suite|Ste|Unit|#)\s*[A-Za-z0-9-]+)?/g),
];

export const PATTERN_COUNTS = { secrets: SECRET_PATTERNS.length, pii: PII_PATTERNS.length, total: SECRET_PATTERNS.length + PII_PATTERNS.length };

// HIPAA safe-harbor style identifiers: all PII plus secrets. GDPR: all PII + secrets. PCI: card data + secrets + bank.
const PCI_PII = new Set(["credit_card", "iban", "us_bank_account_labeled"]);

export function patternsForPreset(preset) {
  const p = PRESETS.includes(preset) ? preset : "all";
  if (p === "secrets_only") return SECRET_PATTERNS;
  if (p === "pii_only") return PII_PATTERNS;
  if (p === "pci") return [...SECRET_PATTERNS, ...PII_PATTERNS.filter((x) => PCI_PII.has(x.id))];
  return [...SECRET_PATTERNS, ...PII_PATTERNS];
}

const SEVERITY_WEIGHT = { critical: 40, high: 25, medium: 12, low: 5 };

function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

function lineOf(starts, offset) {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}

export function previewOf(value) {
  const v = String(value).replace(/\s+/g, " ");
  if (v.length <= 6) return "*".repeat(v.length);
  return v.slice(0, 3) + "*".repeat(Math.min(12, v.length - 5)) + v.slice(-2);
}

// Find all non-overlapping matches.
export function detect(text, preset = "all") {
  const patterns = patternsForPreset(preset);
  const raw = [];
  for (const p of patterns) {
    p.re.lastIndex = 0;
    let m;
    let guard = 0;
    while ((m = p.re.exec(text)) !== null && guard++ < 5000) {
      if (m[0].length === 0) { p.re.lastIndex++; continue; }
      let value = m[0];
      let start = m.index;
      if (p.flags === 1 && m[1] !== undefined) {
        const idx = m[0].lastIndexOf(m[1]);
        start = m.index + idx;
        value = m[1];
      }
      if (p.validate && !p.validate(value)) continue;
      raw.push({ start, end: start + value.length, value, p });
    }
  }
  // Resolve overlaps: earlier start first; on tie, longer match; secrets before PII on exact tie.
  raw.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start) || (a.p.group === "secret" ? -1 : 1));
  const chosen = [];
  let lastEnd = -1;
  for (const r of raw) {
    if (r.start < lastEnd) {
      // Allow a longer match that fully contains the previous one to replace it (e.g. connection string vs url creds).
      const prev = chosen[chosen.length - 1];
      if (prev && r.start <= prev.start && r.end > prev.end) { chosen.pop(); chosen.push(r); lastEnd = r.end; }
      continue;
    }
    chosen.push(r);
    lastEnd = r.end;
  }
  return chosen;
}

function riskLevel(score) {
  if (score >= 80) return "critical";
  if (score >= 50) return "high";
  if (score >= 20) return "medium";
  if (score > 0) return "low";
  return "none";
}

export function summarize(text, matches) {
  const starts = lineIndex(text);
  const counts = {};
  const categoryCounts = {};
  let score = 0;
  const seen = new Set();
  const findings = matches.map((m) => {
    counts[m.p.id] = (counts[m.p.id] || 0) + 1;
    categoryCounts[m.p.category] = (categoryCounts[m.p.category] || 0) + 1;
    const k = m.p.id + "\u0000" + m.value;
    if (!seen.has(k)) { seen.add(k); score += SEVERITY_WEIGHT[m.p.severity] || 5; }
    return {
      type: m.p.id,
      group: m.p.group,
      category: m.p.category,
      severity: m.p.severity,
      preview: previewOf(m.value),
      line: lineOf(starts, m.start),
      offset: m.start,
      length: m.end - m.start,
    };
  });
  score = Math.min(100, score);
  const has = (fn) => matches.some((m) => fn(m.p));
  return {
    findings,
    counts,
    category_counts: categoryCounts,
    total_findings: matches.length,
    risk_score: score,
    risk_level: riskLevel(score),
    safe_to_send: matches.length === 0,
    compliance_flags: {
      pci_risk: has((p) => PCI_PII.has(p.id)),
      hipaa_risk: has((p) => p.group === "pii"),
      gdpr_risk: has((p) => p.group === "pii"),
      secret_leak_risk: has((p) => p.group === "secret"),
    },
  };
}

// ---------------- AES-GCM restore tokens ----------------

function b64url(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function unb64url(str) {
  const s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function importAesKey(raw, usage) {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [usage]);
}

export async function sealMap(map) {
  const keyBytes = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await importAesKey(keyBytes, "encrypt");
  const pt = new TextEncoder().encode(JSON.stringify({ v: 1, map }));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode("scrubgate-restore-v1") }, key, pt));
  const blob = new Uint8Array(iv.length + ct.length);
  blob.set(iv, 0);
  blob.set(ct, iv.length);
  return { restore_key: b64url(keyBytes), restore_token: "sgt1." + b64url(blob) };
}

export async function openMap(restoreToken, restoreKey) {
  const tok = String(restoreToken || "");
  if (!tok.startsWith("sgt1.")) throw new Error("Invalid restore_token format.");
  const keyBytes = unb64url(restoreKey);
  if (keyBytes.length !== 32) throw new Error("Invalid restore_key: expected a 256-bit key.");
  const blob = unb64url(tok.slice(5));
  if (blob.length < 12 + 16) throw new Error("Invalid restore_token.");
  const iv = blob.subarray(0, 12);
  const ct = blob.subarray(12);
  const key = await importAesKey(keyBytes, "decrypt");
  let pt;
  try {
    pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode("scrubgate-restore-v1") }, key, ct);
  } catch {
    throw new Error("Could not decrypt restore_token: wrong restore_key or tampered token.");
  }
  const obj = JSON.parse(new TextDecoder().decode(pt));
  return obj.map || {};
}

// Scrub text. Returns redacted text + summary + optional restore material.
export async function scrub(text, opts = {}) {
  const preset = PRESETS.includes(opts.preset) ? opts.preset : "all";
  const reversible = opts.reversible === true || opts.reversible === "true";
  const matches = detect(text, preset);
  const summary = summarize(text, matches);
  const counters = {};
  const valueToPlaceholder = new Map();
  const map = {};
  let out = "";
  let cursor = 0;
  for (const m of matches) {
    out += text.slice(cursor, m.start);
    const vk = m.p.placeholder + "\u0000" + m.value;
    let ph = valueToPlaceholder.get(vk);
    if (!ph) {
      counters[m.p.placeholder] = (counters[m.p.placeholder] || 0) + 1;
      ph = "[" + m.p.placeholder + "_" + counters[m.p.placeholder] + "]";
      valueToPlaceholder.set(vk, ph);
      map[ph] = m.value;
    }
    m.placeholder = ph;
    out += ph;
    cursor = m.end;
  }
  out += text.slice(cursor);
  summary.findings.forEach((f, i) => { f.placeholder = matches[i].placeholder; });
  const result = {
    redacted_text: out,
    preset,
    ...summary,
    unique_values_replaced: Object.keys(map).length,
    zero_retention: true,
  };
  if (reversible) {
    const sealed = await sealMap(map);
    result.reversible = true;
    result.restore_token = sealed.restore_token;
    result.restore_key = sealed.restore_key;
    result.restore_note = "Keep restore_key private: it is returned only to you and never stored by ScrubGate. POST { text: <processed redacted text>, restore_token, restore_key } to /api/restore to re-hydrate placeholders.";
  } else {
    result.reversible = false;
  }
  return result;
}

export async function restore(text, restoreToken, restoreKey) {
  const map = await openMap(restoreToken, restoreKey);
  const placeholders = Object.keys(map).sort((a, b) => b.length - a.length);
  let restored = String(text);
  let count = 0;
  for (const ph of placeholders) {
    if (!restored.includes(ph)) continue;
    const parts = restored.split(ph);
    count += parts.length - 1;
    restored = parts.join(map[ph]);
  }
  return { restored_text: restored, restored_count: count, placeholders_available: placeholders.length, zero_retention: true };
}

export async function sha256Hex(input) {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
