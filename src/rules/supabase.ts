import { basename, extname } from "node:path";
import type { Finding, Rule, RuleContext } from "../types.js";
import {
  adjustForDocs,
  blankComments,
  codeFiles,
  findingAt,
  isEnvFile,
  LineIndex,
  matchAll,
  matchingParen,
  stringMask,
} from "./util.js";

// ---------------------------------------------------------------------------------------------
// VP005: Supabase table without Row Level Security
// ---------------------------------------------------------------------------------------------

/** A table name, optionally schema-qualified, optionally "quoted". */
const NAME = String.raw`((?:"[^"]+"|[A-Za-z_][\w$]*)(?:\s*\.\s*(?:"[^"]+"|[A-Za-z_][\w$]*))?)`;
const CREATE_TABLE = new RegExp(
  String.raw`\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${NAME}`,
  "gi",
);
const ENABLE_RLS = new RegExp(
  String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${NAME}\s+enable\s+row\s+level\s+security`,
  "gi",
);

/** Normalise `public."Notes"`, `notes` and `PUBLIC.notes` to the same key: `public.notes`. */
export function normaliseTableName(raw: string): { schema: string; table: string; key: string } {
  const parts = raw.split(/\s*\.\s*/).map((p) => p.replace(/^"|"$/g, "").toLowerCase());
  const table = parts.length > 1 ? (parts[1] as string) : (parts[0] as string);
  const schema = parts.length > 1 ? (parts[0] as string) : "public";
  return { schema, table, key: `${schema}.${table}` };
}

/** Blank out SQL comments but keep every character's position, so line numbers stay right. */
export function stripSqlComments(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "))
    .replace(/--[^\n]*/g, (m) => " ".repeat(m.length));
}

const DISABLE_RLS = new RegExp(
  String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${NAME}\s+disable\s+row\s+level\s+security`,
  "gi",
);
const DROP_TABLE = new RegExp(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?${NAME}`, "gi");

interface TableEvent {
  key: string;
  kind: "create" | "enable" | "disable" | "drop";
  file: string;
  index: LineIndex;
  offset: number;
}

interface TableState {
  created?: TableEvent;
  enabled: boolean;
  lastDisable?: TableEvent;
  everEnabled: boolean;
}

/** Order file paths the way migration tools do: by name, with numbers compared as numbers. */
const byPath = (a: string, b: string): number => a.localeCompare(b, "en", { numeric: true });

/** Things only a Supabase database has: its auth helpers, its API roles and its storage schema. */
const SUPABASE_SQL_HINT =
  /\bauth\s*\.\s*(?:uid|jwt|role|users)\b|\bstorage\s*\.\s*(?:objects|buckets)\b|\bto\s+(?:[\w",\s]*,\s*)?(?:anon|authenticated|service_role)\b|\bsupabase\b/i;

/**
 * Replay every SQL file in filename order and return the final Row Level Security state per table.
 * Only SQL that belongs to a Supabase project counts (see supabaseDirs), or that uses something only
 * Supabase has (auth.uid(), the anon or authenticated roles). Plain Postgres, MySQL or SQLite
 * schemas have no public API to protect, so they are left alone.
 */
export function analyseSql(ctx: RuleContext): Map<string, TableState> {
  const projects = supabaseDirs(ctx);
  for (const file of ctx.files) {
    if (extname(file.relPath).toLowerCase() !== ".sql") continue;
    if (SUPABASE_SQL_HINT.test(stripSqlComments(ctx.readFile(file.relPath))))
      projects.add(dirOf(file.relPath));
  }
  const sqlFiles = ctx.files
    .filter((f) => extname(f.relPath).toLowerCase() === ".sql" && inSupabaseProject(projects, f.relPath))
    .map((f) => f.relPath)
    .sort(byPath);
  const states = new Map<string, TableState>();
  const stateOf = (key: string): TableState => {
    let st = states.get(key);
    if (!st) {
      st = { enabled: false, everEnabled: false };
      states.set(key, st);
    }
    return st;
  };

  for (const rel of sqlFiles) {
    const raw = ctx.readFile(rel);
    if (!raw) continue;
    const sql = stripSqlComments(raw);
    const index = new LineIndex(raw);
    const events: TableEvent[] = [];
    const collect = (regex: RegExp, kind: TableEvent["kind"]): void => {
      for (const match of matchAll(regex, sql)) {
        const { schema, key } = normaliseTableName(match[1] ?? "");
        if (schema !== "public") continue;
        events.push({ key, kind, file: rel, index, offset: match.index });
      }
    };
    collect(CREATE_TABLE, "create");
    collect(ENABLE_RLS, "enable");
    collect(DISABLE_RLS, "disable");
    collect(DROP_TABLE, "drop");
    events.sort((a, b) => a.offset - b.offset);

    for (const ev of events) {
      if (ev.kind === "drop") {
        states.delete(ev.key);
        continue;
      }
      const st = stateOf(ev.key);
      if (ev.kind === "create") {
        st.created ??= ev;
      } else if (ev.kind === "enable") {
        st.enabled = true;
        st.everEnabled = true;
      } else {
        st.enabled = false;
        st.lastDisable = ev;
      }
    }
  }
  return states;
}

const vp005: Rule = {
  id: "VP005",
  title: "Supabase table without Row Level Security",
  severity: "high",
  category: "database",
  summary: "A table in the public schema is created without turning on Row Level Security (RLS).",
  why:
    "Supabase lets the browser talk to your database directly using the anon key, which is public by design. " +
    "Row Level Security is the only thing deciding which rows each user may see or change. With RLS off, " +
    "anyone who has your project URL can read, edit or delete every row in the table.",
  fix: [
    "Turn on RLS for the table, then add policies that say who can do what.",
    "",
    "1. Add a new migration that enables RLS:",
    "     alter table public.todos enable row level security;",
    "2. Add a policy. This one lets each signed-in user see and change only their own rows:",
    '     create policy "own rows" on public.todos',
    "       for all using (auth.uid() = user_id) with check (auth.uid() = user_id);",
    "3. With RLS on and no policies, nobody can read the table through the API. That is a safe default:",
    "   add policies for exactly what your app needs.",
    "4. Test it: sign in as one user and make sure you cannot see another user's rows.",
  ].join("\n"),
  docs: "https://supabase.com/docs/guides/database/postgres/row-level-security",
  check(ctx) {
    const findings: Finding[] = [];
    for (const [key, st] of analyseSql(ctx)) {
      if (st.enabled) continue;
      // The last migration that switched RLS off wins, otherwise the CREATE TABLE is where it went wrong.
      const at = st.lastDisable ?? st.created;
      if (!at) continue;
      const base =
        st.lastDisable !== undefined
          ? st.everEnabled
            ? `Row Level Security is turned off again for table "${key}"`
            : `Row Level Security is turned off for table "${key}"`
          : `Table "${key}" is created with Row Level Security off`;
      const { severity, message } = adjustForDocs(at.file, "high", base);
      findings.push(findingAt("VP005", severity, at.file, at.index, at.offset, message));
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP006: Supabase service role key used in browser code
// ---------------------------------------------------------------------------------------------

const SERVICE_ROLE_TOKEN = /\b\w*service[_-]?role\w*/gi;
/** A string that is the argument of an env lookup: `process.env["X"]`, `process.env?.["X"]`, `env.get("X")`, `getenv("X")`. */
const ENV_LOOKUP_BEFORE = /(?:\benv\s*(?:\?\.)?\s*\[|\benv\.get\s*\(|\bgetenv\s*\()\s*$/;

/** True when the match sits in a string that is not the name of an env variable being read. */
function isPlainStringMention(text: string, inString: Uint8Array, offset: number): boolean {
  if (!inString[offset]) return false;
  let start = offset;
  while (start > 0 && inString[start - 1]) start--;
  return !ENV_LOOKUP_BEFORE.test(text.slice(Math.max(0, start - 30), start));
}

/** True for names that clearly point at the service role key, not at a role list or a helper function. */
function isServiceRoleKeyName(token: string): boolean {
  const lower = token.toLowerCase();
  if (!/service[_-]?role/.test(lower)) return false;
  return /key|secret|token/.test(lower) || lower.includes("supabase");
}

const vp006: Rule = {
  id: "VP006",
  title: "Supabase service role key used in browser code",
  severity: "critical",
  category: "database",
  summary: "Code that runs in the browser uses the Supabase service_role key.",
  why:
    "The service_role key skips Row Level Security completely. It is meant for trusted servers only. " +
    "If it reaches the browser, anyone can read, change or delete everything in your database.",
  fix: [
    "Use the anon key in the browser and keep the service_role key on the server.",
    "",
    "1. In browser code, create the client with the anon (public) key:",
    "     createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY)",
    "2. Anything that really needs admin rights goes in a server route, a server action or a Supabase",
    "   Edge Function, reading the service role key from a server-only env variable.",
    "3. Make sure Row Level Security is on for every table (see VP005), so the anon key is safe.",
    "4. If the service role key was ever shipped, roll it in the Supabase dashboard",
    "   (Project Settings > API keys) and update your server env.",
  ].join("\n"),
  docs: "https://supabase.com/docs/guides/api/api-keys",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      if (!ctx.isClientSide(file.relPath)) continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      // Comments and plain string mentions (a list of roles, say) are not a leaked key.
      const text = blankComments(raw, "c");
      const index = new LineIndex(raw);
      const lines = new Set<number>();
      const inString = stringMask(text);
      for (const match of matchAll(SERVICE_ROLE_TOKEN, text)) {
        if (!isServiceRoleKeyName(match[0])) continue;
        if (isPlainStringMention(text, inString, match.index)) continue;
        const { line } = index.position(match.index);
        if (lines.has(line)) continue;
        lines.add(line);
        const { severity, message } = adjustForDocs(
          file.relPath,
          "critical",
          "Supabase service role key referenced in a file the browser loads",
        );
        findings.push(findingAt("VP006", severity, file.relPath, index, match.index, message));
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP017: Supabase policy that lets everyone in
// ---------------------------------------------------------------------------------------------

const CREATE_POLICY = new RegExp(
  String.raw`\bcreate\s+policy\s+("[^"]+"|[\w$]+)\s+on\s+${NAME}([^;]*);`,
  "gi",
);
const POLICY_TRUE_USING = /\busing\s*\(\s*\(?\s*true\s*\)?\s*\)/i;
const POLICY_TRUE_CHECK = /\bwith\s+check\s*\(\s*\(?\s*true\s*\)?\s*\)/i;
const POLICY_COMMAND = /\bfor\s+(all|select|insert|update|delete)\b/i;
const POLICY_ROLES = /\bto\s+([\w",\s]+?)(?=\s+(?:using|with)\b|\s*$)/i;
const TRUSTED_ROLES = new Set(["service_role", "postgres", "supabase_admin"]);
/** Tables whose rows are normally private to a user, so a read-everything policy is a leak. */
const PRIVATE_TABLE =
  /user|profile|account|order|payment|message|chat|member|customer|subscription|invoice|token|secret|session|email|private|setting|address|booking|conversation|note|todo|task|document|file|credit|wallet|transaction|log|audit|lead|contact/i;

const vp017: Rule = {
  id: "VP017",
  title: "Supabase policy that lets everyone in",
  severity: "high",
  category: "database",
  summary: "A Row Level Security policy says USING (true), so the rule checks nothing.",
  why:
    "Turning on Row Level Security does not protect a table by itself. A policy with USING (true) or " +
    "WITH CHECK (true) tells Postgres that every row is allowed for every caller, so the anon key, which " +
    "is public, can read or change everything. It looks safe in the dashboard because the RLS badge is on.",
  fix: [
    "Replace true with a check on who the user is, and limit the policy to the roles that need it.",
    "",
    "1. Let each signed-in user reach only their own rows:",
    '     create policy "own rows" on public.todos',
    "       for all to authenticated",
    "       using (auth.uid() = user_id) with check (auth.uid() = user_id);",
    "2. For data that really is public, make it read-only:  for select using (true)",
    "   and keep writes behind an ownership check.",
    '3. Drop the open policy:  drop policy "name" on public.todos;',
    "4. Test it: call the API with only the anon key and make sure you cannot see or change other rows.",
  ].join("\n"),
  docs: "https://supabase.com/docs/guides/database/postgres/row-level-security",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (extname(file.relPath).toLowerCase() !== ".sql") continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const sql = stripSqlComments(raw);
      const index = new LineIndex(raw);
      for (const match of matchAll(CREATE_POLICY, sql)) {
        const name = (match[1] ?? "").replace(/^"|"$/g, "");
        const { schema, table, key } = normaliseTableName(match[2] ?? "");
        if (schema !== "public") continue;
        const rest = match[3] ?? "";
        const usingTrue = POLICY_TRUE_USING.test(rest);
        const checkTrue = POLICY_TRUE_CHECK.test(rest);
        if (!usingTrue && !checkTrue) continue;
        const roles = (POLICY_ROLES.exec(rest)?.[1] ?? "")
          .split(",")
          .map((r) => r.trim().replace(/"/g, "").toLowerCase())
          .filter(Boolean);
        if (roles.length > 0 && roles.every((r) => TRUSTED_ROLES.has(r))) continue;
        const command = (POLICY_COMMAND.exec(rest)?.[1] ?? "all").toLowerCase();
        const writes = command !== "select";
        if (!writes && !PRIVATE_TABLE.test(table)) continue;
        const clause = usingTrue ? "USING (true)" : "WITH CHECK (true)";
        const base = writes
          ? `Policy "${name}" on "${key}" lets every user change rows (${clause})`
          : `Policy "${name}" on "${key}" lets every user read all rows of what looks like private data (${clause})`;
        const { severity, message } = adjustForDocs(file.relPath, "high", base);
        findings.push(findingAt("VP017", severity, file.relPath, index, match.index, message));
      }
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP018: tables from Drizzle or Prisma with no Row Level Security migration
// ---------------------------------------------------------------------------------------------

const DRIZZLE_TABLE = /\bpgTable\s*\(\s*(["'`])([\w-]+)\1/g;
/** Signs inside the pgTable(...) call itself: a policy in its extra-config callback. */
const DRIZZLE_INSIDE_SIGNS = /\bpgPolicy\s*\(|\.withRLS\s*\(/;
/** Calls chained right after pgTable(...), such as `.enableRLS()`. */
const DRIZZLE_CHAIN = /^(?:\s*\.\s*\w+\s*\([^()]*\))+/;
/** A Prisma model: either all on one line (`model X { id Int @id }`) or a block that ends with `}` at the start of a line. */
const PRISMA_MODEL = /^[ \t]*model[ \t]+(\w+)\s*(?:\{([^\n{}]*)\}[ \t]*(?:\/\/[^\n]*)?$|\{([\s\S]*?)^\})/gm;

/** Folder of a file, "" for the project root. */
function dirOf(relPath: string): string {
  const i = relPath.lastIndexOf("/");
  return i === -1 ? "" : relPath.slice(0, i);
}

/**
 * Folders that belong to a Supabase project: the one that holds a supabase/ folder, a package.json
 * that depends on @supabase packages, or an env file that mentions a supabase URL or variable.
 */
export function supabaseDirs(ctx: RuleContext): Set<string> {
  const dirs = new Set<string>();
  for (const file of ctx.allFiles) {
    const parts = file.relPath.split("/");
    const at = parts.indexOf("supabase");
    if (at !== -1 && at < parts.length - 1) dirs.add(parts.slice(0, at).join("/"));
  }
  for (const file of ctx.files) {
    const name = basename(file.relPath);
    if (name === "package.json" && /"(?:@supabase\/[\w-]+|supabase)"\s*:/.test(ctx.readFile(file.relPath))) {
      dirs.add(dirOf(file.relPath));
    } else if (
      isEnvFile(file.relPath) &&
      /supabase\.(?:co|com)|SUPABASE_/i.test(ctx.readFile(file.relPath))
    ) {
      dirs.add(dirOf(file.relPath));
    }
  }
  return dirs;
}

/** True when a file sits inside a Supabase project: its own folder or any folder above it qualifies. */
export function inSupabaseProject(dirs: Set<string>, relPath: string): boolean {
  for (let dir = dirOf(relPath); ; dir = dirOf(dir)) {
    if (dirs.has(dir)) return true;
    if (dir === "") return false;
  }
}

/**
 * Does this one `pgTable(...)` declaration turn on RLS in code? That means `.enableRLS()` right
 * after it, a `pgPolicy(...)` or `.withRLS(` inside it, or a `pgPolicy(...).link(table)` elsewhere.
 * Other tables in the same file do not count. Comments must already be blanked.
 */
function drizzleTableHasRls(text: string, at: number, matchLength: number): boolean {
  const open = text.indexOf("(", at);
  const close = open === -1 || open > at + matchLength ? -1 : matchingParen(text, open);
  if (close === -1) return false;
  if (DRIZZLE_INSIDE_SIGNS.test(text.slice(open, close))) return true;
  if (/\.\s*(?:enableRLS|withRLS)\s*\(/.test(DRIZZLE_CHAIN.exec(text.slice(close + 1))?.[0] ?? ""))
    return true;
  const variable = /\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*$/.exec(
    text.slice(Math.max(0, at - 120), at),
  )?.[1];
  return variable !== undefined && new RegExp(String.raw`\.link\s*\(\s*${variable}\s*\)`).test(text);
}

const vp018: Rule = {
  id: "VP018",
  title: "ORM table without Row Level Security",
  severity: "medium",
  category: "database",
  summary: "A Drizzle or Prisma table in a Supabase project has no migration that turns on RLS.",
  why:
    "ORMs create tables without Row Level Security, and Supabase exposes every table in the public schema " +
    "through its API. If the table is never given RLS, anyone with your project URL and the public anon key " +
    "can read or change it directly, even though your app only ever reaches it through the ORM.",
  fix: [
    "Turn on RLS for the table in a migration, then add policies for what the public API may do.",
    "",
    "1. Add a SQL migration (Drizzle: drizzle-kit generate --custom, Prisma: prisma migrate dev --create-only):",
    '     alter table public."Post" enable row level security;',
    "2. With RLS on and no policies, the public API sees nothing. Your ORM keeps working, because it",
    "   connects as a database role that skips RLS. That is a safe default.",
    "3. Add policies only for what browsers should do through the Supabase client.",
    "4. Drizzle users can also declare it in code with .enableRLS() on the table.",
  ].join("\n"),
  docs: "https://supabase.com/docs/guides/database/postgres/row-level-security",
  check(ctx) {
    const projects = supabaseDirs(ctx);
    if (projects.size === 0) return [];
    const states = analyseSql(ctx);
    const handled = (name: string): boolean => {
      const st = states.get(`public.${name.toLowerCase()}`);
      // SQL migrations for this table are VP005's job. Only tables with no SQL trail get flagged here.
      return st !== undefined;
    };
    const findings: Finding[] = [];

    for (const file of codeFiles(ctx)) {
      if (!/\.[cm]?[jt]s$/.test(file.relPath)) continue;
      if (!inSupabaseProject(projects, file.relPath)) continue;
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      if (!text.includes("pgTable")) continue;
      const raw = blankComments(text, "c");
      const index = new LineIndex(text);
      const seen = new Set<string>();
      for (const match of matchAll(DRIZZLE_TABLE, raw)) {
        const name = match[2] ?? "";
        if (seen.has(name) || handled(name)) continue;
        if (drizzleTableHasRls(raw, match.index, match[0].length)) continue;
        seen.add(name);
        const base = `Drizzle table "${name}" has no migration that turns on Row Level Security`;
        const adjusted = adjustForDocs(file.relPath, "medium", base);
        findings.push(
          findingAt("VP018", adjusted.severity, file.relPath, index, match.index, adjusted.message),
        );
      }
    }

    for (const file of ctx.files) {
      if (basename(file.relPath) !== "schema.prisma" && extname(file.relPath) !== ".prisma") continue;
      if (!inSupabaseProject(projects, file.relPath)) continue;
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      for (const match of matchAll(PRISMA_MODEL, text)) {
        const model = match[1] ?? "";
        const body = match[2] ?? match[3] ?? "";
        const schemaName = /@@schema\(\s*["']([^"']+)["']/.exec(body)?.[1];
        if (schemaName && schemaName !== "public") continue;
        const mapped = /@@map\(\s*["']([^"']+)["']/.exec(body)?.[1] ?? model;
        if (handled(mapped)) continue;
        const base = `Prisma model "${model}" has no migration that turns on Row Level Security`;
        const adjusted = adjustForDocs(file.relPath, "medium", base);
        findings.push(
          findingAt("VP018", adjusted.severity, file.relPath, index, match.index, adjusted.message),
        );
      }
    }
    return findings;
  },
};

export const supabaseRules: Rule[] = [vp005, vp006, vp017, vp018];
