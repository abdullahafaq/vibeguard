import { describe, expect, it } from "vitest";
import { normaliseTableName, stripSqlComments } from "../src/rules/supabase.js";
import { findingsFor, makeProject } from "./helpers.js";

describe("VP005 Supabase table without Row Level Security", () => {
  it("flags a public table that never gets RLS, pointing at the create statement", async () => {
    const root = makeProject({
      "supabase/migrations/0001_init.sql": [
        "-- profiles are fine",
        "create table public.profiles (id uuid primary key);",
        "alter table public.profiles enable row level security;",
        "",
        "create table if not exists public.notes (",
        "  id bigint primary key,",
        "  body text",
        ");",
      ].join("\n"),
    });
    const findings = await findingsFor(root, "VP005");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "high",
      file: "supabase/migrations/0001_init.sql",
      line: 5,
      message: 'Table "public.notes" is created with Row Level Security off',
    });
  });

  it("accepts RLS enabled in a later migration, with quotes, schema prefix and any casing", async () => {
    const root = makeProject({
      "supabase/migrations/0001.sql":
        'CREATE TABLE "public"."Todos" (id int);\nCreate Table posts (id int);\n',
      "supabase/migrations/0002.sql":
        'ALTER TABLE public."Todos" ENABLE ROW LEVEL SECURITY;\nalter table if exists only posts enable row level security;\n',
    });
    expect(await findingsFor(root, "VP005")).toEqual([]);
  });

  it("ignores commented-out statements and tables outside the public schema", async () => {
    const root = makeProject({
      "db/schema.sql": [
        "-- create table public.old_notes (id int);",
        "/* create table public.drafts (id int); */",
        "create table private.audit_log (id int);",
        "create temp table scratch (id int);",
      ].join("\n"),
    });
    expect(await findingsFor(root, "VP005")).toEqual([]);
  });

  it("normalises table names", () => {
    expect(normaliseTableName('public."Notes"').key).toBe("public.notes");
    expect(normaliseTableName("notes").key).toBe("public.notes");
    expect(normaliseTableName("auth . users")).toMatchObject({ schema: "auth", table: "users" });
  });

  it("keeps line numbers when stripping comments", () => {
    const sql = "/* one\ntwo */\n-- three\nselect 1;";
    const stripped = stripSqlComments(sql);
    expect(stripped.length).toBe(sql.length);
    expect(stripped.split("\n")).toHaveLength(4);
    expect(stripped).toContain("select 1;");
  });
});

describe("VP006 Supabase service role key used in browser code", () => {
  it("flags the service role key in a client component", async () => {
    const root = makeProject({
      "components/Admin.tsx":
        "const supabase = createClient(url, process.env.NEXT_PUB§LIC_SUPABASE_SERVICE_ROLE_KEY!);\n",
    });
    const findings = await findingsFor(root, "VP006");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", line: 1 });
    expect(findings[0]?.message).toContain("browser");
  });

  it("does not flag the service role key in server code", async () => {
    const root = makeProject({
      "app/api/admin/route.ts":
        "const supabase = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n",
      "supabase/functions/cleanup/index.ts": 'const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");\n',
      "lib/admin.server.ts": "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n",
    });
    expect(await findingsFor(root, "VP006")).toEqual([]);
  });
});

describe("VP018 Prisma models", () => {
  it("handles a model written on one line and a multi-line one", async () => {
    const root = makeProject({
      "supabase/config.toml": "",
      "prisma/schema.prisma": ["model Post { id Int @id }", "model Comment {", "  id Int @id", "}", ""].join(
        "\n",
      ),
    });
    const findings = await findingsFor(root, "VP018");
    expect(findings.map((f) => f.message.match(/"(\w+)"/)?.[1]).sort()).toEqual(["Comment", "Post"]);
  });
});
