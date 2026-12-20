import { basename, extname } from "node:path";
import { maskIn, maskSecret } from "../mask.js";
import type { Finding, Rule, Severity } from "../types.js";
import {
  adjustForDocs,
  callArgs,
  codeFiles,
  envFiles,
  findingAt,
  isExampleFile,
  LineIndex,
  makeSnippet,
  matchAll,
  stringMask,
  withoutComments,
} from "./util.js";

/**
 * Collects findings for one file, at most one per rule per line. A high finding in a test, an
 * example or documentation is lowered to medium, the same as in the secret and database rules.
 */
function collector(ruleId: string, file: string, index: LineIndex, out: Finding[]) {
  const lines = new Set<number>();
  return (offset: number, severity: Severity, message: string, snippet?: string): void => {
    const { line } = index.position(offset);
    if (lines.has(line)) return;
    lines.add(line);
    const adjusted = adjustForDocs(file, severity, message);
    out.push(findingAt(ruleId, adjusted.severity, file, index, offset, adjusted.message, snippet));
  };
}

/** True if the expression is a plain string literal with nothing interpolated. */
export function isStringLiteral(expr: string): boolean {
  const e = expr.trim();
  if (/^"(?:[^"\\]|\\.)*"$/.test(e) || /^'(?:[^'\\]|\\.)*'$/.test(e)) return true;
  return /^`(?:[^`\\$]|\\.|\$(?!\{))*`$/.test(e);
}

// ---------------------------------------------------------------------------------------------
// VP008: CORS open to every website
// ---------------------------------------------------------------------------------------------

const CORS_PATTERNS: { regex: RegExp; message: string; needsCorsWord?: boolean }[] = [
  {
    regex: /Access-Control-Allow-Origin['"]?\s*[:,=]\s*['"]\*['"]/gi,
    message: "Access-Control-Allow-Origin is set to *, so any website can call this endpoint",
  },
  {
    regex: /Access-Control-Allow-Origin['"]?\s*,\s*['"]?value['"]?\s*:\s*['"]\*['"]/gi,
    message: "Access-Control-Allow-Origin is set to *, so any website can call this endpoint",
  },
  {
    regex: /\bcors\(\s*\)/g,
    message: "The cors middleware is used with no options, which allows every website",
  },
  {
    regex: /\borigin\s*:\s*['"]\*['"]/g,
    message: "CORS origin is *, so any website can call this endpoint",
    needsCorsWord: true,
  },
  {
    regex: /\borigin\s*:\s*true\b/g,
    needsCorsWord: true,
    message: "CORS origin is set to true, which echoes back any website's origin, so every site is allowed",
  },
  {
    regex: /\ballow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/g,
    message: "allow_origins is a wildcard, so any website can call this API",
  },
  {
    regex: /\bCORS\(\s*app\s*\)/g,
    message: "CORS is enabled for the whole app with no options, which allows every website",
  },
  {
    regex: /\bCORS_ALLOW_ALL_ORIGINS\s*=\s*True\b/g,
    message: "CORS_ALLOW_ALL_ORIGINS is on, so any website can call this API",
  },
];

/** The word "cors" (the cors package, @fastify/cors, a cors option) or a CORS header: the file really configures CORS. */
const CORS_WORD = /\bcors\b|@\w+\/cors\b|Access-Control-/i;

/** `credentials: true` (not the browser-side `withCredentials: true`) or the matching header or Python flag. */
const CREDENTIALS =
  /\bcredentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[:,]\s*['"]?true|allow_credentials\s*=\s*True|supports_credentials\s*=\s*True/i;

const vp008: Rule = {
  id: "VP008",
  title: "CORS open to every website",
  severity: "medium",
  category: "web",
  summary: "Your server tells browsers that any website may call it.",
  why:
    "CORS decides which other websites can make requests to your API from a visitor's browser. Allowing " +
    "every origin means a random site can call your endpoints, and if cookies or credentials are allowed " +
    "too, it can do so as your logged-in users. That raises this to high.",
  fix: [
    "List the exact origins that should be allowed instead of allowing all of them.",
    "",
    "1. Express (cors package):",
    '     app.use(cors({ origin: ["https://my-app.com"], credentials: true }));',
    "2. Next.js or plain headers: set Access-Control-Allow-Origin to your own domain, not to a wildcard.",
    '3. FastAPI: allow_origins=["https://my-app.com"].',
    "4. If the API is truly public and uses no cookies or auth headers, a wildcard can be fine. Then add",
    "   this path to .vibepatrolignore or run with --ignore VP008.",
  ].join("\n"),
  docs: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      // YAML here is mostly CI config and issue templates, which often quote CORS examples.
      if ([".yml", ".yaml", ".md"].includes(extname(file.relPath).toLowerCase())) continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const add = collector("VP008", file.relPath, index, findings);
      const withCredentials = CREDENTIALS.test(text);
      const mentionsCors = CORS_WORD.test(text);
      for (const { regex, message, needsCorsWord } of CORS_PATTERNS) {
        // An origin option also appears in configs that have nothing to do with CORS.
        if (needsCorsWord && !mentionsCors) continue;
        for (const match of matchAll(regex, text)) {
          add(
            match.index,
            withCredentials ? "high" : "medium",
            withCredentials ? `${message}, with credentials allowed` : message,
          );
        }
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP009: SQL built by gluing strings together
// ---------------------------------------------------------------------------------------------

/** Something that really looks like SQL, not just a sentence starting with "Delete". */
const SQL_SHAPE =
  /^\s*(?:select\b[\s\S]*?\bfrom\b|insert\s+into\b|update\s+[\w."`[\]]+\s+set\b|delete\s+from\b)/i;

/** `.query(`, `.execute(`, `.raw(`, `sql.unsafe(`, Prisma's `$queryRawUnsafe(` and `$executeRawUnsafe(` followed by a template literal. */
const CALL_WITH_TEMPLATE =
  /(?:\.(?:query|execute|raw|unsafe|all|run|get|exec|prepare|each)|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`((?:[^`\\]|\\.)*)`/g;
/** `"SELECT ... " + userInput` */
const CONCAT = /(["'])((?:select|insert|update|delete)\b(?:(?!\1)[^\\\n]|\\.)*)\1\s*\+/gi;
/** Python: `execute(f"SELECT ... {x}")`, `execute("..." % x)`, `execute("...".format(x))`. */
const PY_FSTRING = /\bexecute(?:many)?\s*\(\s*f(["']{1,3})([\s\S]*?)\1/g;
const PY_FORMAT = /\bexecute(?:many)?\s*\(\s*(["'])((?:(?!\1)[^\\\n]|\\.)*)\1\s*(?:%|\.format\s*\()/g;

/** `const sql = \`select ... ${x}\`` or `const sql = "select ..." + x`, remembered by variable name. */
const SQL_DECL = /\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?=[`"'])/g;
const SQL_APPEND = /\b(\w+)\s*\+=\s*(?!["'`][^"'`$\n]*["'`]\s*;?\s*$)([^;\n]+)/gm;
const SQL_RUNNERS = String.raw`(?:\.(?:query|execute|all|run|get|raw|unsafe|exec|prepare|each)|\$queryRawUnsafe|\$executeRawUnsafe)`;
const PY_SQL_DECL =
  /^[ \t]*(\w+)\s*=\s*(?:f(["']{1,3})([\s\S]*?)\2|(["'])((?:(?!\4)[^\\\n])*)\4\s*(?:%|\.format\s*\())/gm;
/** Interpolations that only build a list of placeholders are not injection. */
const PLACEHOLDER_INTERPOLATION = /placeholder|\.map\(|\.join\(|^\s*\d+\s*$/i;

/** Read a JS string or template literal that starts at `start` (a quote or backtick). Returns its body and end. */
function readJsString(text: string, start: number): { body: string; end: number } | null {
  const quote = text[start] as string;
  for (let i = start + 1; i < text.length; i++) {
    const ch = text[i] as string;
    if (ch === "\\") i++;
    else if (ch === quote) return { body: text.slice(start + 1, i), end: i + 1 };
    else if (ch === "\n" && quote !== "`") return null;
  }
  return null;
}

/**
 * True when what follows a `+` is only number and string literals, for example `+ 1` or
 * `+ " and b = $2"`. Gluing in constants cannot inject anything. `rest` starts right after the `+`.
 */
function appendsOnlyConstants(rest: string): boolean {
  let i = 0;
  for (;;) {
    while (i < rest.length && /\s/.test(rest[i] as string)) i++;
    const ch = rest[i];
    if (ch === undefined) return false;
    if (ch === '"' || ch === "'") {
      const str = readJsString(rest, i);
      if (!str) return false;
      i = str.end;
    } else if (ch === "`") {
      const str = readJsString(rest, i);
      if (!str || str.body.includes("${")) return false;
      i = str.end;
    } else {
      const num = /^-?\d[\d_]*(?:\.\d+)?(?![\w$.])/.exec(rest.slice(i));
      if (!num) return false;
      i += num[0].length;
    }
    // After an operand: another `+` keeps the chain going, anything that continues the expression is not constant.
    let j = i;
    while (j < rest.length && (rest[j] === " " || rest[j] === "\t")) j++;
    const next = rest[j];
    if (next === "+") {
      i = j + 1;
      continue;
    }
    if (next === "\n" || next === "\r") {
      let k = j;
      while (k < rest.length && /\s/.test(rest[k] as string)) k++;
      if (rest[k] === "+") {
        i = k + 1;
        continue;
      }
      return true;
    }
    return next === undefined || /[;,)\]}]/.test(next);
  }
}

/** True if any `${...}` in a template body is something other than a list of placeholders. */
function hasRiskyInterpolation(body: string): boolean {
  const parts = body.match(/\$\{[^}]*\}/g) ?? [];
  return parts.some((part) => !PLACEHOLDER_INTERPOLATION.test(part.slice(2, -1)));
}

/** Find SQL assembled in a variable that is later handed to a query function. */
function sqlVariables(text: string, ext: string): { name: string; offset: number; how: string }[] {
  const found: { name: string; offset: number; how: string }[] = [];
  if (ext === ".py") {
    for (const match of matchAll(PY_SQL_DECL, text)) {
      const body = match[3] ?? match[5] ?? "";
      if (!SQL_SHAPE.test(body)) continue;
      if (match[3] !== undefined && !/\{[^}]+\}/.test(body)) continue;
      found.push({ name: match[1] ?? "", offset: match.index, how: "an f-string, % or .format()" });
    }
    return found;
  }
  const literalSql = new Map<string, number>();
  for (const match of matchAll(SQL_DECL, text)) {
    const start = match.index + match[0].length;
    const str = readJsString(text, start);
    if (!str || !SQL_SHAPE.test(str.body)) continue;
    const name = match[1] ?? "";
    const quote = text[start] as string;
    const rest = text.slice(str.end, str.end + 40);
    if (quote === "`") {
      if (hasRiskyInterpolation(str.body))
        found.push({ name, offset: match.index, how: "a template string" });
      else literalSql.set(name, match.index);
    } else if (/^\s*\+/.test(rest)) {
      if (!appendsOnlyConstants(text.slice(str.end).replace(/^\s*\+/, ""))) {
        found.push({ name, offset: match.index, how: "+" });
      } else literalSql.set(name, match.index);
    } else {
      literalSql.set(name, match.index);
    }
  }
  // `sql += " and id = " + id` on a variable that holds SQL.
  for (const match of matchAll(SQL_APPEND, text)) {
    const name = match[1] ?? "";
    const at = literalSql.get(name);
    if (at === undefined) continue;
    const tail = match[2] ?? "";
    if (/\$\{/.test(tail) ? hasRiskyInterpolation(tail) : /\+|[A-Za-z_$][\w$.]*\s*$/.test(tail)) {
      found.push({ name, offset: at, how: "+=" });
    }
  }
  return found;
}

const vp009: Rule = {
  id: "VP009",
  title: "SQL built by gluing strings together",
  severity: "high",
  category: "web",
  summary: "A SQL query is built by pasting variables into the query text.",
  why:
    "If any part of that variable comes from a user, they can type SQL instead of data and change what " +
    "the query does. This is SQL injection: it can dump every user's data or wipe tables. It is one of " +
    "the oldest and most common attacks on the web.",
  fix: [
    "Pass values as parameters (placeholders) instead of pasting them into the SQL text.",
    "",
    '1. node-postgres:  db.query("select * from users where id = $1", [userId])',
    '2. mysql2:         db.execute("select * from users where id = ?", [userId])',
    "3. postgres.js and Prisma: tagged templates are safe, because values become parameters",
    "   automatically. Use the tagged form, not the Unsafe variants.",
    '4. Python:         cursor.execute("select * from users where id = %s", (user_id,))',
    "5. Never build table or column names from user input. If you must, pick them from a fixed list.",
  ].join("\n"),
  docs: "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      const ext = extname(file.relPath).toLowerCase();
      if (ext === ".sql" || ext === ".json" || ext === ".md") continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const add = collector("VP009", file.relPath, index, findings);

      for (const match of matchAll(CALL_WITH_TEMPLATE, text)) {
        const body = match[1] ?? "";
        if (body.includes("${") && SQL_SHAPE.test(body) && hasRiskyInterpolation(body)) {
          add(match.index, "high", "SQL query built by dropping values into a template string");
        }
      }
      for (const match of matchAll(CONCAT, text)) {
        if (
          SQL_SHAPE.test(match[2] ?? "") &&
          !appendsOnlyConstants(text.slice(match.index + match[0].length))
        ) {
          add(match.index, "high", "SQL query built by joining strings with +");
        }
      }
      for (const variable of sqlVariables(text, ext)) {
        const runner = new RegExp(String.raw`${SQL_RUNNERS}\s*\(\s*${variable.name}\b`);
        if (!runner.test(text)) continue;
        add(variable.offset, "high", `SQL query built in "${variable.name}" by gluing in values, then run`);
      }
      if (ext === ".py") {
        for (const match of matchAll(PY_FSTRING, text)) {
          const body = match[2] ?? "";
          if (/\{[^}]+\}/.test(body) && SQL_SHAPE.test(body)) {
            add(match.index, "high", "SQL query built with an f-string");
          }
        }
        for (const match of matchAll(PY_FORMAT, text)) {
          if (SQL_SHAPE.test(match[2] ?? "")) {
            add(match.index, "high", "SQL query built with % or .format()");
          }
        }
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP010: code that runs or renders untrusted input
// ---------------------------------------------------------------------------------------------

const EVAL_CALL = /(?<![.\w$])eval\s*\(/g;
const NEW_FUNCTION = /\bnew\s+Function\s*\(/g;
const DANGEROUS_HTML = /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}\n]*)/g;
const INNER_HTML = /\.(innerHTML|outerHTML)\s*=(?!=)\s*([^;\n]*)/g;
const V_HTML = /\bv-html\s*=\s*["']([^"']*)["']/g;
/** A sanitiser or escaper (DOMPurify, sanitizeHtml, escapeHtml, sanitizedBody). */
const SANITISER = /sanitiz|sanitis|purif|escap/i;
/** Names that say the opposite: unescapedHtml, unsanitizedBody, non_sanitized, not_escaped, noSanitize. */
const NOT_SANITISED = /(?:un|non|not|no)[_-]?(?:sanitiz|sanitis|purif|escap)/gi;
/** True when the value goes through a sanitiser, ignoring names that say it did not. */
const SANITISED = { test: (value: string) => SANITISER.test(value.replace(NOT_SANITISED, "")) };
const INSERT_ADJACENT = /\.insertAdjacentHTML\s*\(/g;
const DOCUMENT_WRITE = /\bdocument\.write(?:ln)?\s*\(/g;

const vp010: Rule = {
  id: "VP010",
  title: "Code that runs or renders untrusted input",
  severity: "medium",
  category: "web",
  summary: "Text is run as code (eval) or inserted as raw HTML without being cleaned first.",
  why:
    "If any of that text can come from a user, they can inject their own script into your page. That " +
    "script runs as your site, so it can steal sessions, read what the user types or act on their behalf. " +
    "This is called cross-site scripting (XSS).",
  fix: [
    "Render text as text, and clean any HTML you really need with a sanitiser.",
    "",
    "1. React: render {value} normally. Only use raw HTML for content you sanitise first:",
    "     <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />",
    "2. Plain DOM: use element.textContent = value instead of setting innerHTML.",
    "3. Vue: use {{ value }} or v-text, and sanitise anything passed to v-html.",
    "4. Replace eval and new Function with real parsing, for example JSON.parse for data.",
  ].join("\n"),
  docs: "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      const ext = extname(file.relPath).toLowerCase();
      if ([".json", ".yml", ".yaml", ".toml", ".sql", ".xml"].includes(ext)) continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const add = collector("VP010", file.relPath, index, findings);

      const inString = stringMask(text);
      for (const match of matchAll(EVAL_CALL, text)) {
        if (inString[match.index]) continue;
        const args = callArgs(text, match.index + match[0].length - 1);
        const arg = args?.[0]?.text ?? "";
        if (!arg || isStringLiteral(arg)) continue;
        add(match.index, "medium", "eval runs a value that is not a fixed string");
      }
      for (const match of matchAll(NEW_FUNCTION, text)) {
        if (inString[match.index]) continue;
        add(match.index, "medium", "The Function constructor turns text into code");
      }
      for (const match of matchAll(DANGEROUS_HTML, text)) {
        const value = (match[1] ?? "").trim();
        if (isStringLiteral(value) || SANITISED.test(value)) continue;
        add(match.index, "medium", "dangerouslySetInnerHTML renders HTML that is not sanitised");
      }
      for (const match of matchAll(INNER_HTML, text)) {
        const value = (match[2] ?? "").trim();
        if (!value || isStringLiteral(value) || SANITISED.test(value)) continue;
        add(match.index, "medium", `${match[1]} is set from a value that is not sanitised`);
      }
      for (const match of matchAll(INSERT_ADJACENT, text)) {
        const arg = callArgs(text, match.index + match[0].length - 1)?.[1]?.text ?? "";
        if (!arg || isStringLiteral(arg) || SANITISED.test(arg)) continue;
        add(match.index, "medium", "insertAdjacentHTML inserts HTML that is not sanitised");
      }
      for (const match of matchAll(DOCUMENT_WRITE, text)) {
        const arg = callArgs(text, match.index + match[0].length - 1)?.[0]?.text ?? "";
        if (!arg || isStringLiteral(arg) || SANITISED.test(arg)) continue;
        add(match.index, "medium", "document.write writes a value that is not a fixed string");
      }
      if (ext === ".vue" || ext === ".html" || ext === ".htm") {
        for (const match of matchAll(V_HTML, text)) {
          if (SANITISED.test(match[1] ?? "")) continue;
          add(match.index, "medium", "v-html renders raw HTML that is not sanitised");
        }
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP012: weak or hardcoded auth secret
// ---------------------------------------------------------------------------------------------

const WEAK_SECRETS = new Set([
  "secret",
  "changeme",
  "change-me",
  "keyboard cat",
  "mysecret",
  "my-secret",
  "password",
  "123456",
  "supersecret",
  "super-secret",
  "jwt-secret",
  "jwtsecret",
  "test",
  "dev",
]);

const JWT_CALL = /\bjwt\.(?:sign|verify|encode|decode)\s*\(/g;
const JOSE_LITERAL = /\bnew\s+TextEncoder\s*\(\s*\)\s*\.encode\s*\(\s*(["'`])((?:(?!\1)[^\\\n$])+)\1\s*\)/g;
const JOSE_IDENT = /\bnew\s+TextEncoder\s*\(\s*\)\s*\.encode\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/g;
const SESSION_SECRET =
  /\bsecret\s*:\s*(["'])(secret|changeme|keyboard cat|mysecret|password|123456|supersecret)\1/gi;
const ENV_AUTH_SECRET =
  /^\s*(?:export\s+)?(NEXTAUTH_SECRET|AUTH_SECRET|JWT_SECRET|SESSION_SECRET)\s*=\s*(.*)$/gm;

const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;

/** The text of a string constant declared in this file (`const SECRET = "..."`), or null. */
export function constantString(text: string, name: string, python = false): string | null {
  const escaped = name.replace(/[$]/g, "\\$");
  const re = python
    ? new RegExp(
        String.raw`^[ \t]*${escaped}\s*(?::[^=\n]+)?=\s*(["'])((?:(?!\1)[^\\\n])+)\1[ \t]*(?:#.*)?$`,
        "m",
      )
    : new RegExp(
        String.raw`\b(?:const|let|var)\s+${escaped}\s*(?::[^=\n]+)?=\s*(["'\x60])((?:(?!\1)[^\\\n$])+)\1`,
      );
  return re.exec(text)?.[2] ?? null;
}

/** The value on an .env line: quotes removed, and an inline `# comment` cut off. */
export function envValue(raw: string): string {
  const text = raw.trim();
  const quoted = /^(["'])(.*?)\1(?:\s+#.*|\s*)$/.exec(text);
  if (quoted) return quoted[2] ?? "";
  return text.replace(/\s+#.*$/, "").trim();
}

/** True when a secret value is too short or on the list of well-known defaults. */
export function isWeakSecret(value: string): boolean {
  return value.length < 16 || WEAK_SECRETS.has(value.toLowerCase());
}

const vp012: Rule = {
  id: "VP012",
  title: "Weak or hardcoded auth secret",
  severity: "high",
  category: "secrets",
  summary: "The secret that signs your logins or sessions is hardcoded, short or a well-known default.",
  why:
    "This secret is what proves a login token or session cookie came from your server. If someone knows " +
    "or can guess it, they can forge a token and sign in as any user, including admins. Defaults like " +
    '"keyboard cat" are in every tutorial, so attackers try them first.',
  fix: [
    "Generate a long random secret, keep it in an env variable, and read it from there.",
    "",
    "1. Generate one:  openssl rand -base64 32",
    "2. Put it in .env.local (and your host's env settings):  AUTH_SECRET=the-value-you-generated",
    "3. Read it in code:  jwt.sign(payload, process.env.AUTH_SECRET)",
    "4. Changing the secret logs everyone out. That is expected, and it is what you want if the old one",
    "   leaked.",
  ].join("\n"),
  docs: "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const add = collector("VP012", file.relPath, index, findings);
      const snippetWithout = (offset: number, secret: string): string => {
        const { line, column } = index.position(offset);
        return makeSnippet(maskIn(index.lineText(line), secret), column);
      };

      const python = extname(file.relPath).toLowerCase() === ".py";
      for (const match of matchAll(JWT_CALL, text)) {
        const secretArg = callArgs(text, match.index + match[0].length - 1)?.[1];
        if (!secretArg) continue;
        if (isStringLiteral(secretArg.text)) {
          const secret = secretArg.text.slice(1, -1);
          if (!secret) continue;
          add(
            secretArg.offset,
            "high",
            "JWT secret is a hardcoded string",
            snippetWithout(secretArg.offset, secret),
          );
        } else if (IDENTIFIER.test(secretArg.text)) {
          const secret = constantString(text, secretArg.text, python);
          if (!secret) continue;
          add(
            secretArg.offset,
            "high",
            `JWT secret is stored in the constant ${secretArg.text} in this file`,
            snippetWithout(secretArg.offset, secret),
          );
        }
      }
      const usesJose = /from\s+["']jose["']|require\(\s*["']jose["']\s*\)/.test(text);
      if (usesJose) {
        for (const match of matchAll(JOSE_LITERAL, text)) {
          const secret = match[2] ?? "";
          add(match.index, "high", "JWT secret is a hardcoded string", snippetWithout(match.index, secret));
        }
        for (const match of matchAll(JOSE_IDENT, text)) {
          const name = match[1] ?? "";
          const secret = constantString(text, name);
          if (!secret) continue;
          add(
            match.index,
            "high",
            `JWT secret is stored in the constant ${name} in this file`,
            snippetWithout(match.index, secret),
          );
        }
      }
      for (const match of matchAll(SESSION_SECRET, text)) {
        add(
          match.index,
          "high",
          "Session secret is a well-known default from tutorials",
          snippetWithout(match.index, match[2] ?? ""),
        );
      }
    }

    for (const file of envFiles(ctx)) {
      if (isExampleFile(file.relPath)) continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const add = collector("VP012", file.relPath, index, findings);
      for (const match of matchAll(ENV_AUTH_SECRET, text)) {
        const name = match[1] ?? "";
        const value = envValue(match[2] ?? "");
        if (!value || !isWeakSecret(value)) continue;
        const reason = WEAK_SECRETS.has(value.toLowerCase())
          ? "a well-known default"
          : "shorter than 16 characters";
        add(match.index, "high", `${name} is ${reason}`, `${name}=${maskSecret(value)}`);
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP013: debug mode left on
// ---------------------------------------------------------------------------------------------

const DJANGO_DEBUG = /^DEBUG\s*=\s*True\b/gm;
const FLASK_DEBUG_RUN = /\.run\s*\([^)]*\bdebug\s*=\s*True/g;
const FLASK_DEBUG_ENV = /^\s*(?:export\s+)?FLASK_DEBUG\s*=\s*["']?(?:1|true)["']?\s*$/gim;
const EXPRESS_DEV = /\bapp\.set\(\s*["']env["']\s*,\s*["']development["']\s*\)/g;

const vp013: Rule = {
  id: "VP013",
  title: "Debug mode left on",
  severity: "medium",
  category: "web",
  summary: "Your app has debug mode switched on in a way that will reach production.",
  why:
    "Debug mode shows detailed error pages with your code, settings and sometimes secrets to anyone who " +
    "triggers an error. Flask's debugger goes further and lets visitors run Python on your server. It " +
    "is meant for your laptop only.",
  fix: [
    "Read debug mode from an env variable that is off by default, and leave it off in production.",
    "",
    "1. Django (settings.py):",
    '     DEBUG = os.environ.get("DJANGO_DEBUG") == "1"',
    "2. Flask: remove debug from app.run(...) and use flask run --debug locally instead.",
    "   Never set FLASK_DEBUG=1 in .env.production.",
    "3. Express: let NODE_ENV decide, and set NODE_ENV=production on your host.",
  ].join("\n"),
  docs: "https://docs.djangoproject.com/en/stable/ref/settings/#debug",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      const name = basename(file.relPath).toLowerCase();
      const ext = extname(name);
      if (ext !== ".py" && ![".js", ".ts", ".mjs", ".cjs", ".mts", ".cts"].includes(ext)) continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const add = collector("VP013", file.relPath, index, findings);

      if (ext === ".py") {
        if (/^settings.*\.py$/.test(name) || file.relPath.split("/").includes("settings")) {
          for (const match of matchAll(DJANGO_DEBUG, text)) {
            add(match.index, "medium", "Django DEBUG is hardcoded to True");
          }
        }
        for (const match of matchAll(FLASK_DEBUG_RUN, text)) {
          add(match.index, "medium", "Flask app runs with debug=True");
        }
      } else {
        for (const match of matchAll(EXPRESS_DEV, text)) {
          add(match.index, "medium", "Express env is forced to development");
        }
      }
    }

    for (const file of envFiles(ctx)) {
      if (!basename(file.relPath).startsWith(".env.production")) continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const add = collector("VP013", file.relPath, index, findings);
      for (const match of matchAll(FLASK_DEBUG_ENV, text)) {
        add(match.index, "medium", "FLASK_DEBUG is on in your production env file");
      }
    }
    return findings;
  },
};

export const webRules: Rule[] = [vp008, vp009, vp010, vp012, vp013];
