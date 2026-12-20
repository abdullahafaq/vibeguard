/**
 * Masking: vibepatrol never prints a full secret. We keep a well-known prefix (so you can tell
 * which service the key belongs to) and the last 4 characters (so you can match it to the key
 * in your dashboard). Everything in between becomes dots.
 */

const DOTS = "••••••••";

/** Known prefixes, longest first so "sk-ant-" wins over "sk-". */
const KNOWN_PREFIXES = [
  "github_pat_",
  "sb_secret_",
  "whsec_",
  "npm_",
  "hf_",
  "xai-",
  "gsk_",
  "pplx-",
  "r8_",
  "SG.",
  "re_",
  "sk-proj-",
  "sk-ant-",
  "sk_live_",
  "sk_test_",
  "rk_live_",
  "rk_test_",
  "xoxa-",
  "xoxb-",
  "xoxp-",
  "xoxr-",
  "xoxs-",
  "ghp_",
  "gho_",
  "ghu_",
  "ghs_",
  "ghr_",
  "AKIA",
  "ASIA",
  "AIza",
  "sk-",
  "eyJ",
];

/** Secrets shorter than this are fully hidden, because the last 4 characters would give too much away. */
const MIN_LENGTH_FOR_TAIL = 12;

/**
 * Mask a secret, keeping a known prefix and the last 4 characters.
 *
 * @example maskSecret("sk-ant-api03-...3f2a") // "sk-ant-••••••••3f2a"
 */
export function maskSecret(secret: string): string {
  const prefix = KNOWN_PREFIXES.find((p) => secret.startsWith(p)) ?? "";
  const rest = secret.length - prefix.length;
  if (secret.length < MIN_LENGTH_FOR_TAIL || rest < MIN_LENGTH_FOR_TAIL) {
    return prefix + DOTS;
  }
  return prefix + DOTS + secret.slice(-4);
}

/** Replace every occurrence of `secret` inside `text` with its masked form. */
export function maskIn(text: string, secret: string): string {
  if (!secret) return text;
  return text.split(secret).join(maskSecret(secret));
}

/** Patterns for anything that looks like a credential. Used as a safety net on every snippet we print. */
const SECRET_SHAPES: RegExp[] = [
  /sk-ant-[A-Za-z0-9_-]{20,}/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/g,
  /\b[sr]k_(?:live|test)_[0-9a-zA-Z]{16,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{36,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\bAIza[0-9A-Za-z_-]{35}/g,
  /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
  /\bwhsec_[A-Za-z0-9]{24,}/g,
  /\bnpm_[A-Za-z0-9]{36}\b/g,
  /\bhf_[A-Za-z0-9]{30,}/g,
  /\bxai-[A-Za-z0-9_]{80,}/g,
  /\bgsk_[A-Za-z0-9]{52,}/g,
  /\bpplx-[A-Za-z0-9]{48,}/g,
  /\br8_[A-Za-z0-9]{37,}/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g,
  /\bre_(?:[A-Za-z0-9]{6,}_[A-Za-z0-9]{16,}|[A-Za-z0-9]{32,})\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
];

/** `scheme://user:password@host`: the password is hidden, the rest stays so you can find the line. */
const URL_PASSWORD =
  /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/'"`]+:)([^\s@/'"`]+)(@)/g;

/**
 * Mask anything secret-shaped in a line of text. This runs on every snippet before it is
 * printed or written to a report, so even rules that aren't about secrets can't leak one.
 */
export function redact(text: string): string {
  let out = text;
  for (const shape of SECRET_SHAPES) {
    out = out.replace(shape, (match) => maskSecret(match));
  }
  out = out.replace(
    URL_PASSWORD,
    (_all, head: string, _password: string, at: string) => `${head}${DOTS}${at}`,
  );
  return out;
}

/** Mask the value half of a `NAME=value` line from a .env file. */
export function maskEnvLine(line: string): string {
  const match = /^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=\s*)(.*)$/.exec(line);
  if (!match) return redact(line);
  const head = match[1] ?? "";
  const raw = (match[2] ?? "").trim();
  if (!raw) return line;
  const quote = raw[0] === '"' || raw[0] === "'" ? raw[0] : "";
  const value = quote && raw.endsWith(quote) && raw.length > 1 ? raw.slice(1, -1) : raw;
  if (!value) return line;
  return `${head}${quote}${maskSecret(value)}${quote}`;
}
