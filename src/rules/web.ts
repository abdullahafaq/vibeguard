import { basename, extname } from "node:path";
import { maskIn, maskSecret } from "../mask.js";
import type { Finding, Rule, Severity } from "../types.js";
import {
  callArgs,
  codeFiles,
  envFiles,
  findingAt,
  isExampleFile,
  LineIndex,
  makeSnippet,
  matchAll,
} from "./util.js";

/** Collects findings for one file, at most one per rule per line. */
function collector(ruleId: string, file: string, index: LineIndex, out: Finding[]) {
  const lines = new Set<number>();
  return (offset: number, severity: Severity, message: string, snippet?: string): void => {
    const { line } = index.position(offset);
    if (lines.has(line)) return;
    lines.add(line);
    out.push(findingAt(ruleId, severity, file, index, offset, message, snippet));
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

const CORS_PATTERNS: { regex: RegExp; message: string }[] = [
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
  { regex: /\borigin\s*:\s*['"]\*['"]/g, message: "CORS origin is *, so any website can call this endpoint" },
  {
    regex: /\borigin\s*:\s*true\b/g,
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

const CREDENTIALS =
  /credentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[:,]\s*['"]?true|allow_credentials\s*=\s*True|supports_credentials\s*=\s*True/i;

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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      const add = collector("VP008", file.relPath, index, findings);
      const withCredentials = CREDENTIALS.test(text);
      for (const { regex, message } of CORS_PATTERNS) {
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
  /(?:\.(?:query|execute|raw|unsafe)|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`((?:[^`\\]|\\.)*)`/g;
/** `"SELECT ... " + userInput` */
const CONCAT = /(["'])((?:select|insert|update|delete)\b(?:(?!\1)[^\\\n]|\\.)*)\1\s*\+/gi;
/** Python: `execute(f"SELECT ... {x}")`, `execute("..." % x)`, `execute("...".format(x))`. */
const PY_FSTRING = /\bexecute(?:many)?\s*\(\s*f(["']{1,3})([\s\S]*?)\1/g;
const PY_FORMAT = /\bexecute(?:many)?\s*\(\s*(["'])((?:(?!\1)[^\\\n]|\\.)*)\1\s*(?:%|\.format\s*\()/g;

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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      const add = collector("VP009", file.relPath, index, findings);

      for (const match of matchAll(CALL_WITH_TEMPLATE, text)) {
        const body = match[1] ?? "";
        if (body.includes("${") && SQL_SHAPE.test(body)) {
          add(match.index, "high", "SQL query built by dropping values into a template string");
        }
      }
      for (const match of matchAll(CONCAT, text)) {
        if (SQL_SHAPE.test(match[2] ?? "")) {
          add(match.index, "high", "SQL query built by joining strings with +");
        }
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
const SANITISED = /sanitize|sanitise|purify|escape/i;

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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      const add = collector("VP010", file.relPath, index, findings);

      for (const match of matchAll(EVAL_CALL, text)) {
        const args = callArgs(text, match.index + match[0].length - 1);
        const arg = args?.[0]?.text ?? "";
        if (!arg || isStringLiteral(arg)) continue;
        add(match.index, "medium", "eval runs a value that is not a fixed string");
      }
      for (const match of matchAll(NEW_FUNCTION, text)) {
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
const SESSION_SECRET =
  /\bsecret\s*:\s*(["'])(secret|changeme|keyboard cat|mysecret|password|123456|supersecret)\1/gi;
const ENV_AUTH_SECRET =
  /^\s*(?:export\s+)?(NEXTAUTH_SECRET|AUTH_SECRET|JWT_SECRET|SESSION_SECRET)\s*=\s*(.*)$/gm;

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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      const add = collector("VP012", file.relPath, index, findings);
      const snippetWithout = (offset: number, secret: string): string => {
        const { line, column } = index.position(offset);
        return makeSnippet(maskIn(index.lineText(line), secret), column);
      };

      for (const match of matchAll(JWT_CALL, text)) {
        const secretArg = callArgs(text, match.index + match[0].length - 1)?.[1];
        if (!secretArg || !isStringLiteral(secretArg.text)) continue;
        const secret = secretArg.text.slice(1, -1);
        if (!secret) continue;
        add(
          secretArg.offset,
          "high",
          "JWT secret is a hardcoded string",
          snippetWithout(secretArg.offset, secret),
        );
      }
      const usesJose = /from\s+["']jose["']|require\(\s*["']jose["']\s*\)/.test(text);
      if (usesJose) {
        for (const match of matchAll(JOSE_LITERAL, text)) {
          const secret = match[2] ?? "";
          add(match.index, "high", "JWT secret is a hardcoded string", snippetWithout(match.index, secret));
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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      const add = collector("VP012", file.relPath, index, findings);
      for (const match of matchAll(ENV_AUTH_SECRET, text)) {
        const name = match[1] ?? "";
        const value = (match[2] ?? "").trim().replace(/^(["'])(.*)\1$/, "$2");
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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      const add = collector("VP013", file.relPath, index, findings);
      for (const match of matchAll(FLASK_DEBUG_ENV, text)) {
        add(match.index, "medium", "FLASK_DEBUG is on in your production env file");
      }
    }
    return findings;
  },
};

export const webRules: Rule[] = [vp008, vp009, vp010, vp012, vp013];
