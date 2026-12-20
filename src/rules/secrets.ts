import { basename, extname } from "node:path";
import { maskEnvLine, maskIn } from "../mask.js";
import type { Finding, Rule, RuleContext } from "../types.js";
import {
  envFiles,
  exposureOf,
  findingAt,
  isCodeFile,
  isEnvFile,
  isExampleFile,
  isSecretScannable,
  LineIndex,
  makeSnippet,
  matchAll,
} from "./util.js";

// ---------------------------------------------------------------------------------------------
// VP001: secret key hardcoded in code
// ---------------------------------------------------------------------------------------------

interface SecretPattern {
  label: string;
  regex: RegExp;
  /** Require the key body to contain both a letter and a digit, which every real key does. */
  needsMixed: boolean;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { label: "Anthropic API key", regex: /sk-ant-[A-Za-z0-9_-]{20,}/g, needsMixed: true },
  { label: "OpenAI API key", regex: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}/g, needsMixed: true },
  { label: "Stripe secret key", regex: /\b[sr]k_live_[0-9a-zA-Z]{16,}/g, needsMixed: true },
  { label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/g, needsMixed: false },
  { label: "GitHub token", regex: /\bgh[pousr]_[A-Za-z0-9]{36,}/g, needsMixed: true },
  { label: "Slack token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, needsMixed: true },
];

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
    const body = token.replace(/^[a-z]+[-_](?:[a-z]+[-_])?/i, "");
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
    for (const file of ctx.files) {
      const rel = file.relPath;
      if (!isSecretScannable(rel) || isEnvFile(rel) || isExampleFile(rel)) continue;
      const text = ctx.readFile(rel);
      if (!text) continue;
      const index = new LineIndex(text);
      const seen = new Set<string>();
      const push = (offset: number, label: string, secret?: string): void => {
        const { line, column } = index.position(offset);
        const key = `${line}:${label}`;
        if (seen.has(key)) return;
        seen.add(key);
        const lineText = index.lineText(line);
        const snippet = makeSnippet(secret ? maskIn(lineText, secret) : lineText, column);
        findings.push({
          ruleId: "VP001",
          severity: "critical",
          file: rel,
          line,
          column,
          message: `${label} ${where(ctx, rel)}`,
          snippet,
        });
      };

      for (const pattern of SECRET_PATTERNS) {
        for (const match of matchAll(pattern.regex, text)) {
          const token = match[0];
          const after = text.slice(match.index + token.length, match.index + token.length + 3);
          if (looksLikePlaceholder(token, after, pattern.needsMixed)) continue;
          push(match.index, pattern.label, token);
        }
      }

      for (const match of matchAll(PRIVATE_KEY_HEADER, text)) {
        const { line } = index.position(match.index);
        if (hasKeyBody(index, line)) push(match.index, "Private key");
      }

      for (const match of matchAll(JWT_SHAPE, text)) {
        if (isServiceRoleJwt(match[1] ?? "")) push(match.index, "Supabase service_role key", match[0]);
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
  "DATABASE_URL",
  "DB_PASSWORD",
  "API_SECRET",
  "JWT_SECRET",
  "STRIPE_SECRET",
];
const SECRET_WITH_KEY = ["OPENAI", "ANTHROPIC", "CLAUDE", "ADMIN"];

/**
 * Is the part after the public prefix the name of something secret? `SUPABASE_ANON_KEY` is fine
 * (it is designed to be public). Provider names like OPENAI only count when paired with KEY,
 * TOKEN, SECRET or PASSWORD, so `NEXT_PUBLIC_OPENAI_MODEL` is not flagged.
 */
export function isSecretName(rest: string): boolean {
  if (ALWAYS_SECRET.some((word) => rest.includes(word))) return true;
  if (/(?:^|_)SK(?:_|$)/.test(rest)) return true;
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
      const text = ctx.readFile(rel);
      if (!text) continue;
      const index = new LineIndex(text);
      const seen = new Set<string>();
      for (const match of matchAll(PUBLIC_PREFIX, text)) {
        const name = match[0];
        const rest = match[2] ?? "";
        if (!isSecretName(rest)) continue;
        const { line } = index.position(match.index);
        const key = `${line}:${name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const message = env
          ? `${name} is set here and will be shipped to the browser`
          : `${name} is used here and is shipped to the browser`;
        const snippet = env ? makeSnippet(maskEnvLine(index.lineText(line))) : undefined;
        findings.push(findingAt("VP002", "critical", rel, index, match.index, message, snippet));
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

/** Decide if a file is a key or credentials file, reading at most a substring test (never printing). */
function credentialKind(ctx: RuleContext, relPath: string, size: number): string | null {
  const name = basename(relPath).toLowerCase();
  const ext = extname(name);
  if (isExampleFile(relPath)) return null;
  if (SSH_KEY_NAMES.has(name)) return "an SSH private key";
  if (ext === ".p12" || ext === ".pfx") return "a certificate bundle with a private key";

  const contains = (needle: string): boolean => {
    if (size > 1024 * 1024) return false;
    try {
      return ctx.readFile(relPath).includes(needle);
    } catch {
      return false;
    }
  };

  if (ext === ".pem" || ext === ".key") {
    return contains("PRIVATE KEY") ? "a private key" : null;
  }
  if (ext === ".json") {
    const isCredentialName =
      name.startsWith("service-account") ||
      name.includes("-firebase-adminsdk-") ||
      name === "credentials.json";
    if (isCredentialName && contains('"private_key"')) return "a service account key";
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

export const secretRules: Rule[] = [vp001, vp002, vp003, vp014];
