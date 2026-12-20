import { extname } from "node:path";
import type { Finding, Rule } from "../types.js";
import { codeFiles, findingAt, LineIndex, matchAll } from "./util.js";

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
    const created: { key: string; file: string; index: LineIndex; offset: number }[] = [];
    const enabled = new Set<string>();

    for (const file of ctx.files) {
      if (extname(file.relPath).toLowerCase() !== ".sql") continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const sql = stripSqlComments(raw);
      const index = new LineIndex(raw);
      for (const match of matchAll(CREATE_TABLE, sql)) {
        const { schema, key } = normaliseTableName(match[1] ?? "");
        if (schema !== "public") continue;
        created.push({ key, file: file.relPath, index, offset: match.index });
      }
      for (const match of matchAll(ENABLE_RLS, sql)) {
        enabled.add(normaliseTableName(match[1] ?? "").key);
      }
    }

    const findings: Finding[] = [];
    const reported = new Set<string>();
    for (const table of created) {
      if (enabled.has(table.key) || reported.has(table.key)) continue;
      reported.add(table.key);
      findings.push(
        findingAt(
          "VP005",
          "high",
          table.file,
          table.index,
          table.offset,
          `Table "${table.key}" is created with Row Level Security off`,
        ),
      );
    }
    return findings;
  },
};

// ---------------------------------------------------------------------------------------------
// VP006: Supabase service role key used in browser code
// ---------------------------------------------------------------------------------------------

const SERVICE_ROLE = /SUPABASE_SERVICE_ROLE\w*|SERVICE_ROLE_KEY|\bservice_role\b/g;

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
      const text = ctx.readFile(file.relPath);
      if (!text) continue;
      const index = new LineIndex(text);
      const lines = new Set<number>();
      for (const match of matchAll(SERVICE_ROLE, text)) {
        const { line } = index.position(match.index);
        if (lines.has(line)) continue;
        lines.add(line);
        findings.push(
          findingAt(
            "VP006",
            "critical",
            file.relPath,
            index,
            match.index,
            "Supabase service role key referenced in a file the browser loads",
          ),
        );
      }
    }
    return findings;
  },
};

export const supabaseRules: Rule[] = [vp005, vp006];
