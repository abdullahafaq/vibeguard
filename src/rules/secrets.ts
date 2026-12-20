import { basename, extname } from "node:path";
import { maskEnvLine, maskIn } from "../mask.js";
import type { Finding, Rule, RuleContext, Severity } from "../types.js";
import {
  adjustForDocs,
  envFiles,
  exposureOf,
  findingAt,
  isCodeFile,
  isEnvFile,
  isExampleFile,
  LineIndex,
  looksLikeLiveKey,
  makeSnippet,
  matchAll,
  secretFiles,
  shannonEntropy,
  withoutComments,
} from "./util.js";

// ---------------------------------------------------------------------------------------------
// VP001: secret key hardcoded in code
// ---------------------------------------------------------------------------------------------

interface SecretPattern {
  label: string;
  regex: RegExp;
  /** Require the key body to contain both a letter and a digit, which every real key does. */
  needsMixed: boolean;
  /** Severity for this kind of key. Defaults to critical. */
  severity?: Severity;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { label: "Anthropic API key", regex: /sk-ant-[A-Za-z0-9_-]{20,}/g, needsMixed: true },
  { label: "OpenAI API key", regex: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}/g, needsMixed: true },
  { label: "Stripe secret key", regex: /\b[sr]k_live_[0-9a-zA-Z]{16,}/g, needsMixed: true },
  {
    label: "Stripe test secret key",
    regex: /\b[sr]k_test_[0-9a-zA-Z]{16,}/g,
    needsMixed: true,
    severity: "medium",
  },
  {
    label: "Stripe webhook secret",
    regex: /\bwhsec_[A-Za-z0-9]{24,}/g,
    needsMixed: true,
    severity: "high",
  },
  { label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/g, needsMixed: false },
  // Temporary AWS keys expire and need a session token too, so they rate high, not critical.
  // AWS key IDs use the base32 alphabet (A-Z and 2-7).
  {
    label: "AWS temporary access key",
    regex: /\bASIA[A-Z2-7]{16}\b/g,
    needsMixed: false,
    severity: "high",
  },
  { label: "GitHub token", regex: /\bgh[pousr]_[A-Za-z0-9]{36,}/g, needsMixed: true },
  { label: "GitHub fine-grained token", regex: /\bgithub_pat_[A-Za-z0-9_]{22,}/g, needsMixed: true },
  { label: "Slack token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, needsMixed: true },
  { label: "Supabase secret key", regex: /\bsb_secret_[A-Za-z0-9_-]{20,}/g, needsMixed: true },
  {
    label: "Resend API key",
    regex: /\bre_(?:[A-Za-z0-9]{6,}_[A-Za-z0-9]{16,}|[A-Za-z0-9]{32,})\b/g,
    needsMixed: true,
  },
  {
    label: "SendGrid API key",
    regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g,
    needsMixed: true,
  },
  { label: "npm token", regex: /\bnpm_[A-Za-z0-9]{36}\b/g, needsMixed: true },
  { label: "Hugging Face token", regex: /\bhf_[A-Za-z0-9]{30,}/g, needsMixed: true },
  // Prefix plus a long random body: xAI "xai-" + 80 characters, Groq "gsk_" + 52, Perplexity
  // "pplx-" + 48, Replicate "r8_" + 37. The lengths are minimums, so a longer key still matches.
  { label: "xAI (Grok) API key", regex: /\bxai-[A-Za-z0-9_]{80,}/g, needsMixed: true },
  { label: "Groq API key", regex: /\bgsk_[A-Za-z0-9]{52,}/g, needsMixed: true },
  { label: "Perplexity API key", regex: /\bpplx-[A-Za-z0-9]{48,}/g, needsMixed: true },
  { label: "Replicate API token", regex: /\br8_[A-Za-z0-9]{37,}/g, needsMixed: true },
];

/** Google API keys are public by design in Firebase and Maps setups, so they need context. */
const GOOGLE_API_KEY = /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g;
const FIREBASE_CONTEXT =
  /authDomain|firebaseapp\.com|firebaseConfig|initializeApp|storageBucket|messagingSenderId/;
const MAPS_CONTEXT = /maps|places|geocod|recaptcha|analytics|youtube/i;

const PRIVATE_KEY_HEADER = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |)PRIVATE KEY-----/g;
const JWT_SHAPE = /\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}/g;

const PLACEHOLDER_WORDS =
  /x{4}|your[_-]|example|replace|placeholder|dummy|changeme|redacted|insert|test[_-]?key/i;

/** Filters out obvious placeholders like `sk-xxxxxxxx` or `sk-your_key_here`. */
export function looksLikePlaceholder(token: string, after: string, needsMixed: boolean): boolean {
  if (PLACEHOLDER_WORDS.test(token)) return true;
  if (/(.)\1{4,}/.test(token)) return true;
  if (after.startsWith("...") || after.startsWith("…") || after.startsWith("<") || after.startsWith("*")) {
    return true;
  }
  if (needsMixed) {
    const body = token.replace(/^[a-z][a-z0-9]*[-_](?:[a-z]+[-_])?/i, "");
    if (!/[0-9]/.test(body) || !/[A-Za-z]/.test(body)) return true;
  }
  return false;
}

/** True when the line after a private key header looks like real base64 key material. */
function hasKeyBody(index: LineIndex, headerLine: number): boolean {
  const next = index.lineText(headerLine + 1).trim();
  return /^[A-Za-z0-9+/=]{40,}$/.test(next) || /^Proc-Type:|^Comment:/.test(next);
}

/** Decode a base64url JWT payload and check if it carries the Supabase service_role claim. */
export function isServiceRoleJwt(payload: string): boolean {
  try {
    const json = Buffer.from(payload, "base64url").toString("utf8");
    return /"role"\s*:\s*"service_role"/.test(json);
  } catch {
    return false;
  }
}

/** The part of a key after its vendor prefix ("sk-ant-", "ghp_" and so on). */
function keyBody(token: string): string {
  return token.replace(/^[a-z][a-z0-9]*[-_](?:[a-z]+[-_])?/i, "").replace(/^AIza|^AKIA|^ASIA|^SG\./, "");
}

function where(ctx: RuleContext, relPath: string): string {
  return ctx.isClientSide(relPath) ? "in a file the browser loads" : "hardcoded in this file";
}

const vp001: Rule = {
  id: "VP001",
  title: "Secret key hardcoded in code",
  severity: "critical",
  category: "secrets",
  summary: "A real API key, token or private key is written straight into your code.",
  why:
    "Anyone who can see this file can copy the key and use it as you. If the file ships to the browser, " +
    "that is every visitor to your site, and if it is on GitHub, bots find leaked keys within minutes and " +
    "start spending your money. Deleting the line later does not help, because the key stays in git history.",
  fix: [
    "Move the call to a server route and read the key from process.env. Then rotate the key.",
    "",
    "1. Rotate first: create a new key in the provider's dashboard and revoke the old one. Assume the old",
    "   one is already leaked.",
    "2. Put the new key in .env.local (or your host's environment settings), never in code:",
    "     ANTHROPIC_API_KEY=your-new-key",
    "3. Read it on the server only, for example in app/api/chat/route.ts:",
    "     const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });",
    "4. Have the browser call your route, and return only the answer, never the key.",
    "5. If the key was ever committed or pushed, follow the leaked-key guide:",
    "     https://github.com/abdullahafaq/vibepatrol/blob/main/docs/I-LEAKED-A-KEY.md",
  ].join("\n"),
  docs: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of secretFiles(ctx)) {
      const rel = file.relPath;
      if (isEnvFile(rel) || isExampleFile(rel)) continue;
      const text = ctx.readFile(rel);
      if (!text) continue;
      const index = new LineIndex(text);
      const seen = new Set<string>();
      const push = (
        offset: number,
        label: string,
        secret: string | undefined,
        severity: Severity,
        live: boolean,
      ): void => {
        const { line, column } = index.position(offset);
        const key = `${line}:${label}`;
        if (seen.has(key)) return;
        seen.add(key);
        const lineText = index.lineText(line);
        const snippet = makeSnippet(secret ? maskIn(lineText, secret) : lineText, column);
        const adjusted = adjustForDocs(rel, severity, `${label} ${where(ctx, rel)}`, live);
        findings.push({
          ruleId: "VP001",
          severity: adjusted.severity,
          file: rel,
          line,
          column,
          message: adjusted.message,
          snippet,
        });
      };

      for (const pattern of SECRET_PATTERNS) {
        for (const match of matchAll(pattern.regex, text)) {
          const token = match[0];
          const after = text.slice(match.index + token.length, match.index + token.length + 3);
          if (looksLikePlaceholder(token, after, pattern.needsMixed)) continue;
          const body = keyBody(token);
          if (pattern.needsMixed && body.length >= 20 && shannonEntropy(body) < 2.8) continue;
          push(match.index, pattern.label, token, pattern.severity ?? "critical", looksLikeLiveKey(body));
        }
      }

      for (const match of matchAll(GOOGLE_API_KEY, text)) {
        const token = match[0];
        const after = text.slice(match.index + token.length, match.index + token.length + 3);
        if (looksLikePlaceholder(token, after, true)) continue;
        if (shannonEntropy(token.slice(4)) < 3) continue;
        const around = text.slice(Math.max(0, match.index - 400), match.index + 400);
        // Firebase web config keys are meant to be public.
        if (FIREBASE_CONTEXT.test(around)) continue;
        const severity: Severity = MAPS_CONTEXT.test(index.lineText(index.position(match.index).line))
          ? "medium"
          : "high";
        push(match.index, "Google API key", token, severity, looksLikeLiveKey(token.slice(4)));
      }

      for (const match of matchAll(PRIVATE_KEY_HEADER, text)) {
        const { line } = index.position(match.index);
        if (hasKeyBody(index, line)) push(match.index, "Private key", undefined, "critical", true);
      }

      for (const match of matchAll(JWT_SHAPE, text)) {
        if (isServiceRoleJwt(match[1] ?? "")) {
          push(match.index, "Supabase service_role key", match[0], "critical", true);
        }
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP002: secret exposed through a public env variable
// ---------------------------------------------------------------------------------------------

const PUBLIC_PREFIX =
  /\b(NEXT_PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_|VITE_|REACT_APP_|GATSBY_|PUBLIC_)([A-Z0-9_]+)\b/g;
const ALWAYS_SECRET = [
  "SECRET",
  "SERVICE_ROLE",
  "PRIVATE",
  "PASSWORD",
  "PASSWD",
  "DATABASE_URL",
  "DB_PASSWORD",
  "JWT",
  "WEBHOOK_SIGNING",
];
const SECRET_WITH_KEY = ["OPENAI", "ANTHROPIC", "CLAUDE", "ADMIN"];
/** `API_KEY`, `ACCESS_KEY`, `AUTH_TOKEN` and so on, as whole words. */
const KEY_OR_TOKEN_WORD =
  /(?:^|_)(?:API_?KEY|APIKEY|ACCESS_?KEY|AUTH_?KEY|MASTER_?KEY|ADMIN_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|BEARER|TOKEN)(?:_|$)/;
/** Names that are public by design: publishable, anon and "site" keys, and services whose browser keys are meant to be shown. */
const PUBLIC_BY_DESIGN =
  /ANON|PUBLISHABLE|PUBLIC_KEY|SITE_?KEY|CLIENT_?KEY|FIREBASE|GOOGLE_MAPS|MAPS|MAPBOX|ALGOLIA|POSTHOG|SENTRY|AMPLITUDE|MIXPANEL|SEGMENT|ANALYTICS|RECAPTCHA|TURNSTILE|HCAPTCHA|LOGROCKET|HOTJAR|INTERCOM|CRISP|CSRF|(?:^|_)GA_|GTAG|CLERK_PUBLISHABLE|EMAILJS|SUPABASE_(?!SERVICE)(?!.*SECRET)/;

/**
 * Is the part after the public prefix the name of something secret? Publishable, anon and public
 * keys (`SUPABASE_ANON_KEY`, `STRIPE_PUBLISHABLE_KEY`) are fine, they are designed to be shown.
 * Anything with SECRET, PRIVATE, SERVICE_ROLE, PASSWORD or a token or API key from a provider whose
 * keys are private counts. Provider names like OPENAI also count with a bare KEY, so
 * `NEXT_PUBLIC_OPENAI_MODEL` is not flagged.
 */
export function isSecretName(rest: string): boolean {
  if (/(?:^|_)SK(?:_|$)/.test(rest)) return true;
  if (ALWAYS_SECRET.some((word) => rest.includes(word))) {
    return !/PUBLISHABLE|ANON(?:_|$)/.test(rest) || /SERVICE_ROLE|PRIVATE|SECRET/.test(rest);
  }
  if (PUBLIC_BY_DESIGN.test(rest)) return false;
  if (KEY_OR_TOKEN_WORD.test(rest)) return true;
  if (SECRET_WITH_KEY.some((word) => rest.includes(word)) && /KEY|TOKEN|SECRET|PASSWORD/.test(rest)) {
    return true;
  }
  return false;
}

const vp002: Rule = {
  id: "VP002",
  title: "Secret exposed through a public env variable",
  severity: "critical",
  category: "secrets",
  summary:
    "A secret is stored in an env variable whose prefix tells your framework to ship it to the browser.",
  why:
    'Prefixes like NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_ and REACT_APP_ mean "copy this value into the ' +
    'JavaScript bundle". Anyone can open your site, view the source and read it. Keys for OpenAI, ' +
    "Anthropic, Stripe, Supabase's service role or your database must never have one of these prefixes.",
  fix: [
    "Drop the public prefix, use the variable only in server code, and rotate the key.",
    "",
    "1. Rename the variable without the prefix, for example OPENAI_API_KEY instead of the public version.",
    "2. Move every use of it into server code: an API route, a server action, or a serverless function.",
    "3. Have the browser call that route instead of calling the provider directly.",
    "4. Rotate the key. It has already been shipped to anyone who loaded your site.",
    "",
    "Keys that are designed to be public, like Supabase's anon key or Stripe's publishable key, are fine",
    "with a public prefix. vibepatrol does not flag those.",
  ].join("\n"),
  docs: "https://nextjs.org/docs/app/guides/environment-variables#bundling-environment-variables-for-the-browser",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      const rel = file.relPath;
      const env = isEnvFile(rel);
      if (!env && !isCodeFile(rel)) continue;
      const raw = ctx.readFile(rel);
      if (!raw) continue;
      // A commented-out line is not shipped, so it is not a leak.
      const text = env
        ? raw.replace(/^[ \t]*#.*$/gm, (m) => " ".repeat(m.length))
        : withoutComments(rel, raw);
      const index = new LineIndex(raw);
      const seen = new Set<string>();
      for (const match of matchAll(PUBLIC_PREFIX, text)) {
        const name = match[0];
        const rest = match[2] ?? "";
        if (!isSecretName(rest)) continue;
        const { line } = index.position(match.index);
        const key = `${line}:${name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const base = env
          ? `${name} is set here and will be shipped to the browser`
          : `${name} is used here and is shipped to the browser`;
        const { severity, message } = adjustForDocs(rel, "critical", base);
        const snippet = env ? makeSnippet(maskEnvLine(index.lineText(line))) : undefined;
        findings.push(findingAt("VP002", severity, rel, index, match.index, message, snippet));
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP003: .env file can end up on GitHub
// ---------------------------------------------------------------------------------------------

const vp003: Rule = {
  id: "VP003",
  title: ".env file can end up on GitHub",
  severity: "critical",
  category: "secrets",
  summary: "A .env file with real secrets is committed to git, or nothing stops it from being committed.",
  why:
    ".env files hold your real keys and passwords. If one is committed, anyone who can see the repo can " +
    "read them, and they stay in git history even after you delete the file. Bots scan public GitHub repos " +
    "for exactly this, all day.",
  fix: [
    "Add .env files to .gitignore, stop tracking any that are committed, and rotate the keys inside.",
    "",
    "1. Add these lines to .gitignore:",
    "     .env",
    "     .env.*",
    "     !.env.example",
    "2. If git already tracks the file, stop tracking it (your local copy stays):",
    "     git rm --cached .env.local",
    "3. Commit that change.",
    "4. If the repo was ever pushed, treat every key in the file as leaked and rotate it. The",
    "   leaked-key guide walks you through it:",
    "     https://github.com/abdullahafaq/vibepatrol/blob/main/docs/I-LEAKED-A-KEY.md",
    "5. Keep a .env.example with the variable names and empty values, so others know what to set.",
  ].join("\n"),
  docs: "https://docs.github.com/en/get-started/git-basics/ignoring-files",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of envFiles(ctx)) {
      const rel = file.relPath;
      if (isExampleFile(rel)) continue;
      const exposure = exposureOf(ctx, rel, "high");
      if (!exposure) continue;
      findings.push({
        ruleId: "VP003",
        severity: exposure.severity,
        file: rel,
        message: exposure.committed
          ? `${basename(rel)} is committed to git, so everyone with access to the repo can read it`
          : `${basename(rel)} is not in .gitignore, so the next "git add ." will commit it`,
      });
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP014: private key or credentials file in the project
// ---------------------------------------------------------------------------------------------

const SSH_KEY_NAMES = new Set(["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]);
const KEYSTORE_EXTS = new Set([".keystore", ".jks", ".p12", ".pfx", ".pkcs12"]);
const SERVICE_ACCOUNT_TYPE = /"type"\s*:\s*"service_account"/;
/** Don't open JSON files bigger than this just to look for a service account. */
const MAX_CREDENTIAL_JSON_BYTES = 256 * 1024;

/** Decide if a file is a key or credentials file, reading at most a substring test (never printing). */
function credentialKind(ctx: RuleContext, relPath: string, size: number): string | null {
  const name = basename(relPath).toLowerCase();
  const ext = extname(name);
  if (isExampleFile(relPath)) return null;
  if (SSH_KEY_NAMES.has(name)) return "an SSH private key";
  if (ext === ".p12" || ext === ".pfx" || ext === ".pkcs12") return "a certificate bundle with a private key";
  if (KEYSTORE_EXTS.has(ext)) return "a signing keystore";

  const read = (limit: number): string => {
    if (size > limit) return "";
    try {
      return ctx.readFile(relPath);
    } catch {
      return "";
    }
  };

  if (ext === ".pem" || ext === ".key") {
    return read(1024 * 1024).includes("PRIVATE KEY") ? "a private key" : null;
  }
  if (ext === ".json") {
    const text = read(MAX_CREDENTIAL_JSON_BYTES);
    if (!text.includes('"private_key"')) return null;
    const isCredentialName =
      name.startsWith("service-account") ||
      name.startsWith("serviceaccount") ||
      name.includes("firebase-adminsdk") ||
      name === "credentials.json";
    if (isCredentialName || SERVICE_ACCOUNT_TYPE.test(text)) return "a service account key";
  }
  return null;
}

const vp014: Rule = {
  id: "VP014",
  title: "Private key or credentials file in the project",
  severity: "critical",
  category: "secrets",
  summary: "A private key, SSH key or service account file sits in the project where git can pick it up.",
  why:
    "Files like id_rsa, *.pem or a Firebase service account JSON give full access to a server or a whole " +
    "cloud project. A service account key can read and delete your entire database, skipping all security " +
    "rules. Once committed, the file lives in git history forever.",
  fix: [
    "Move the file out of the project, ignore the pattern, and replace the key if it was ever committed.",
    "",
    "1. Move the file outside the repo (for example ~/.config/my-app/) and point to it with an",
    "   environment variable such as GOOGLE_APPLICATION_CREDENTIALS.",
    "2. Add the pattern to .gitignore, for example:",
    "     *.pem",
    "     service-account*.json",
    "3. If git already tracks it: git rm --cached path/to/file",
    "4. If it was ever pushed, revoke it and make a new one. For Firebase or Google Cloud, delete the key",
    "   under IAM > Service accounts > Keys. For SSH keys, remove the key wherever you added it",
    "   (GitHub settings, servers) and generate a new pair.",
  ].join("\n"),
  docs: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.allFiles) {
      const kind = credentialKind(ctx, file.relPath, file.size);
      if (!kind) continue;
      const exposure = exposureOf(ctx, file.relPath, "high");
      if (!exposure) continue;
      findings.push({
        ruleId: "VP014",
        severity: exposure.severity,
        file: file.relPath,
        message: exposure.committed
          ? `Looks like ${kind}, and it is committed to git`
          : `Looks like ${kind}, and it is not in .gitignore`,
      });
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP015: database connection string with a password in it
// ---------------------------------------------------------------------------------------------

const DB_URL =
  /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?):\/\/([^\s:@/'"`<>{}]+):([^\s@/'"`<>]+)@([^\s/'"`:?#<>]+)/gi;
const DB_NAMES: Record<string, string> = {
  postgres: "PostgreSQL",
  postgresql: "PostgreSQL",
  mysql: "MySQL",
  mariadb: "MariaDB",
  mongodb: "MongoDB",
  "mongodb+srv": "MongoDB",
  redis: "Redis",
  rediss: "Redis",
};
const PLACEHOLDER_PASSWORD =
  /^(?:password|pass|pwd|passwd|secret|changeme|change-me|yourpassword|your[-_]?password|postgres|root|admin|user|test|dev|mysql|example|redis|mongo|mypassword|db[-_]?password|pass(?:word)?123|123456|\*+|x+|\.+|•+)$/i;
const TEMPLATE_VALUE = /^[$%<[{]|\$\{|\{\{|%\(|\bxxx|\*{3,}|\.{3}|•|…|\[YOUR|\bYOUR[-_ ]|<[^>]*>/i;
/** Hosts that only exist inside your machine or your container network. */
const LOCAL_HOST =
  /^(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|[^.]+)$|\.(?:local|internal|lan|test|localhost|svc|cluster|example)$|^(?:example\.(?:com|org|net)|host(?:name)?|your[-_]?host.*|db[-_]?host|.*\.example\.(?:com|org|net))$/i;

/** In a notebook, strings are escaped inside JSON. Blank the backslashes so offsets stay the same. */
function unescapeJsonQuotes(rel: string, text: string): string {
  return rel.endsWith(".ipynb") ? text.replace(/\\"/g, ' "') : text;
}

const vp015: Rule = {
  id: "VP015",
  title: "Database password hardcoded in a connection string",
  severity: "high",
  category: "secrets",
  summary: "A database URL with the username and password written into it sits in your code.",
  why:
    "A URL like postgres://user:password@host/db hands over full access to your database to anyone who can " +
    "read the file. If it is on GitHub or in a browser bundle, bots find it quickly and copy or wipe your " +
    "data. The password also stays in git history after you delete the line.",
  fix: [
    "Move the connection string into an env variable, rotate the password and read it on the server only.",
    "",
    "1. Change the database password in your provider's dashboard (Supabase, Neon, Railway, Atlas, ...).",
    "2. Put the new URL in .env.local or your host's environment settings:",
    "     DATABASE_URL=your-new-connection-string",
    "3. Read it in server code only:",
    "     const db = new Pool({ connectionString: process.env.DATABASE_URL });",
    "4. Make sure .env files are in .gitignore (see VP003).",
    "5. If the old URL was ever pushed, treat it as leaked. The leaked-key guide helps:",
    "     https://github.com/abdullahafaq/vibepatrol/blob/main/docs/I-LEAKED-A-KEY.md",
  ].join("\n"),
  docs: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of secretFiles(ctx)) {
      const rel = file.relPath;
      if (isEnvFile(rel) || isExampleFile(rel)) continue;
      const raw = ctx.readFile(rel);
      if (!raw) continue;
      if (!raw.includes("://")) continue;
      const text = unescapeJsonQuotes(rel, raw);
      const index = new LineIndex(text);
      const seen = new Set<number>();
      for (const match of matchAll(DB_URL, text)) {
        const password = match[3] ?? "";
        const host = match[4] ?? "";
        if (!password || PLACEHOLDER_PASSWORD.test(password) || TEMPLATE_VALUE.test(password)) continue;
        if (TEMPLATE_VALUE.test(match[2] ?? "") || TEMPLATE_VALUE.test(host)) continue;
        if (PLACEHOLDER_WORDS.test(password)) continue;
        if (LOCAL_HOST.test(host)) continue;
        const { line, column } = index.position(match.index);
        if (seen.has(line)) continue;
        seen.add(line);
        const kind = DB_NAMES[(match[1] ?? "").toLowerCase()] ?? "Database";
        const client = ctx.isClientSide(rel);
        const base = `${kind} connection string with a password ${client ? "in a file the browser loads" : "hardcoded in this file"}`;
        const adjusted = adjustForDocs(rel, client ? "critical" : "high", base);
        findings.push({
          ruleId: "VP015",
          severity: adjusted.severity,
          file: rel,
          line,
          column,
          message: adjusted.message,
          snippet: makeSnippet(index.lineText(line), column),
        });
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP016: hardcoded password or secret in a variable
// ---------------------------------------------------------------------------------------------

const SECRET_NAME_WORDS =
  "password|passwd|passphrase|pwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|private[_-]?key|client[_-]?secret|jwt[_-]?secret|signing[_-]?key|encryption[_-]?key";
/** `password: "value"`, `API_KEY = 'value'`, `"jwtSecret": "value"`, `secret := "value"`. */
const QUOTED_ASSIGNMENT = new RegExp(
  String.raw`(?<![\w.-])(["']?)([A-Za-z0-9_.-]*(?:${SECRET_NAME_WORDS})[A-Za-z0-9_-]*)\1\s*(?::=|=(?![=>])|:)\s*(["'\x60])((?:(?!\3)[^\\\n])+)\3`,
  "gi",
);
/** YAML, ini, properties and Dockerfile style: `password: value`, `DB_PASSWORD=value`, `ENV SECRET=value`. */
const BARE_ASSIGNMENT = new RegExp(
  String.raw`^[ \t]*(?:ENV[ \t]+|ARG[ \t]+|export[ \t]+|-[ \t]+)?([A-Za-z0-9_.-]*(?:${SECRET_NAME_WORDS})[A-Za-z0-9_-]*)[ \t]*[=:][ \t]*([^\s"'#\x60][^\s#]*)[ \t]*$`,
  "gim",
);
const BARE_ASSIGNMENT_EXTS = new Set([
  ".yml",
  ".yaml",
  ".ini",
  ".cfg",
  ".conf",
  ".properties",
  ".sh",
  ".bash",
]);
/** Variable names that look like secrets but hold labels, paths, hashes or settings. */
const BENIGN_NAME_SUFFIX =
  /(?:hash|label|placeholder|text|field|input|type|url|uri|path|regex|pattern|length|policy|error|message|msg|title|hint|required|strength|reset|forgot|confirm|visible|show|toggle|file|env|name|header|param|prop|class|selector|route|page|form|button|link|prompt|salt|rounds|ref|id|expires|ttl|min|max|words|list|names|keys)$/i;
const BENIGN_VALUE_WORDS =
  /^(?:true|false|null|none|nil|undefined|string|number|boolean|required|optional|hidden|text|password|secret|authenticated|anonymous|bearer|basic|enabled|disabled)$/i;
const LOCALE_DIRS = new Set([
  "locales",
  "locale",
  "i18n",
  "lang",
  "langs",
  "translations",
  "messages",
  "l10n",
]);

/** True for a value that is clearly a placeholder, a template or a reference to somewhere else. */
export function isPlaceholderValue(value: string): boolean {
  const v = value.trim();
  if (!v) return true;
  if (TEMPLATE_VALUE.test(v)) return true;
  if (/^!|^\$|^@|^vault:|^env:|^ref:|^secret:|^file:|^ssm:|^arn:/i.test(v)) return true;
  if (
    /x{4}|your[-_ ]|example|replace|placeholder|dummy|changeme|change[-_ ]me|redacted|insert|todo|fixme|lorem|sample|foobar|not[-_ ]?set|unset/i.test(
      v,
    )
  ) {
    return true;
  }
  if (/(.)\1{5,}/.test(v)) return true;
  return BENIGN_VALUE_WORDS.test(v);
}

/** Plain words, snake_case or camelCase identifiers and env var names are not secrets. */
function looksLikeIdentifierOrWord(value: string): boolean {
  if (/^[a-z]+(?:[-_ ][a-z]+)*$/.test(value)) return true;
  if (/^[A-Z][A-Z0-9_]+$/.test(value)) return true;
  if (/^[a-z]+(?:[A-Z][a-z]+)+$/.test(value)) return true;
  if (/^[A-Za-z]+(?:\.[A-Za-z]+)+$/.test(value)) return true;
  if ((value.match(/\|/g) ?? []).length >= 2) return true;
  if (/^(?:\.{0,2}\/|https?:\/\/[^@\s]*$|[A-Za-z]:\\)/.test(value)) return true;
  return false;
}

const LABEL_SUFFIX =
  /^(?:field|input|label|name|key|type|header|param|params|text|placeholder|prop|id|env|var|hint|confirm|required|reset|hash|kind|mode)?$/;
const SECRET_WORD =
  /^(?:password|passwd|pwd|passphrase|secret|token|apikey|clientsecret|accesstoken|authtoken|privatekey|secretkey)/;

/** `{ secret: "SecretField" }` or `{ password: "password" }`: the value is a label for the name, not a secret. */
function isLabelForName(name: string, value: string): boolean {
  const flat = (text: string): string => text.toLowerCase().replace(/[^a-z0-9]/g, "");
  const v = flat(value);
  if (v === flat(name)) return true;
  const word = SECRET_WORD.exec(v)?.[0];
  return word !== undefined && LABEL_SUFFIX.test(v.slice(word.length));
}

/** Decide if a quoted value assigned to a secret-looking name is a real hardcoded secret. */
export function isHardcodedSecretValue(value: string): boolean {
  if (value.length < 8 || /\s/.test(value)) return false;
  if (/^pk_(?:test|live)_/.test(value)) return false; // Stripe publishable keys are public by design
  if (isPlaceholderValue(value) || looksLikeIdentifierOrWord(value)) return false;
  if (SECRET_PATTERNS.some((pattern) => new RegExp(pattern.regex.source).test(value))) return false;
  if (/^AIza[0-9A-Za-z_-]{35}$/.test(value)) return false;
  return shannonEntropy(value) >= 3;
}

const vp016: Rule = {
  id: "VP016",
  title: "Hardcoded password or secret in a variable",
  severity: "high",
  category: "secrets",
  summary: "A variable called password, secret, api_key or similar holds a real-looking value in your code.",
  why:
    "A password or secret written into code is readable by everyone who can open the file, in the repo, in " +
    "your build output and in git history forever. Attackers search public repos for names like password " +
    "and api_key because they are so often followed by a real value.",
  fix: [
    "Read the value from an env variable instead, and rotate the one you committed.",
    "",
    "1. Create a new password or secret in whatever it protects, and retire the old one.",
    "2. Put it in .env.local (and your host's env settings), never in code:",
    "     DB_PASSWORD=the-new-value",
    "3. Read it in server code:",
    "     const password = process.env.DB_PASSWORD;",
    "4. Fail early when it is missing, so a forgotten setting is obvious:",
    '     if (!password) throw new Error("DB_PASSWORD is not set");',
    "5. Keep a .env.example with the names and empty values for your teammates.",
  ].join("\n"),
  docs: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of secretFiles(ctx)) {
      const rel = file.relPath;
      const ext = extname(rel).toLowerCase();
      if (isEnvFile(rel) || isExampleFile(rel) || [".md", ".mdx", ".txt"].includes(ext)) continue;
      if (rel.split("/").some((dir) => LOCALE_DIRS.has(dir.toLowerCase()))) continue;
      if (/(?:^|\/)package(?:-lock)?\.json$|tsconfig[^/]*\.json$/.test(rel)) continue;
      const raw = ctx.readFile(rel);
      if (!raw) continue;
      const text = unescapeJsonQuotes(rel, raw);
      const index = new LineIndex(text);
      const lines = new Set<number>();

      const report = (offset: number, name: string, value: string): void => {
        const { line, column } = index.position(offset);
        if (lines.has(line)) return;
        const lineText = index.lineText(line);
        if (/^\s*(?:\/\/|#|\*|\/\*|--|<!--)/.test(lineText)) return;
        lines.add(line);
        const adjusted = adjustForDocs(rel, "high", `Hardcoded value for "${name}" in this file`);
        findings.push({
          ruleId: "VP016",
          severity: adjusted.severity,
          file: rel,
          line,
          column,
          message: adjusted.message,
          snippet: makeSnippet(maskIn(lineText, value), column),
        });
      };

      for (const match of matchAll(QUOTED_ASSIGNMENT, text)) {
        const name = match[2] ?? "";
        const value = match[4] ?? "";
        if (BENIGN_NAME_SUFFIX.test(name)) continue;
        if (!isHardcodedSecretValue(value) || isLabelForName(name, value)) continue;
        report(match.index, name, value);
      }

      const bareOk = BARE_ASSIGNMENT_EXTS.has(ext) || /^(?:dockerfile|containerfile)/i.test(basename(rel));
      if (bareOk) {
        for (const match of matchAll(BARE_ASSIGNMENT, text)) {
          const name = match[1] ?? "";
          const value = match[2] ?? "";
          if (BENIGN_NAME_SUFFIX.test(name)) continue;
          if (!isHardcodedSecretValue(value)) continue;
          report(match.index, name, value);
        }
      }
    }
    return findings;
  },
};

export const secretRules: Rule[] = [vp001, vp002, vp003, vp014, vp015, vp016];
