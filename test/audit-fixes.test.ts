import { describe, expect, it } from "vitest";
import { blankComments } from "../src/rules/util.js";
import { fakeToken, findingsFor, makeProject } from "./helpers.js";

// Secret-shaped test data is built at runtime so no full-format key is ever written into the repo.
const tok = (n: number, seed: number): string => fakeToken(n, seed);

describe("Next.js App Router (VP004, VP006)", () => {
  const serverPage = [
    'import OpenAI from "openai";',
    "export default async function Page() {",
    "  const ai = new OpenAI();",
    "  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;",
    "  return <div>{String(key)}{String(ai)}</div>;",
    "}",
    "",
  ].join("\n");

  it("does not treat a Server Component in app/ as browser code", async () => {
    const root = makeProject({
      "package.json": '{"dependencies":{"next":"15.0.0","openai":"4"}}\n',
      "app/page.tsx": serverPage,
      "src/app/other/page.tsx": serverPage,
    });
    expect(await findingsFor(root, "VP004")).toEqual([]);
    expect(await findingsFor(root, "VP006")).toEqual([]);
  });

  it('still flags the same file once it says "use client"', async () => {
    const root = makeProject({
      "package.json": '{"dependencies":{"next":"15.0.0","openai":"4"}}\n',
      "app/page.tsx": `"use client";\n${serverPage}`,
    });
    expect((await findingsFor(root, "VP004")).map((f) => f.file)).toEqual(["app/page.tsx"]);
    expect((await findingsFor(root, "VP006")).map((f) => f.file)).toEqual(["app/page.tsx"]);
  });

  it("still flags app/ files outside Next.js projects, and components/ inside them", async () => {
    const plain = makeProject({ "app/page.tsx": serverPage });
    expect(await findingsFor(plain, "VP004")).toHaveLength(1);
    const next = makeProject({
      "next.config.mjs": "export default {};\n",
      "components/Chat.tsx": serverPage,
    });
    expect(await findingsFor(next, "VP004")).toHaveLength(1);
  });

  it("also flags dangerouslyAllowBrowser in a Server Component, because that option is always wrong", async () => {
    const root = makeProject({
      "package.json": '{"dependencies":{"next":"15.0.0"}}\n',
      "app/page.tsx": "const c = new OpenAI({ dangerously§AllowBrowser: true });\n",
    });
    expect(await findingsFor(root, "VP004")).toHaveLength(1);
  });
});

describe("VP018 Drizzle, per table", () => {
  const supabase = { "supabase/config.toml": "" };

  it("one .enableRLS() does not hide a different table in the same file", async () => {
    const root = makeProject({
      ...supabase,
      "src/schema.ts": [
        'export const a = pgTable("a", {}).enableRLS();',
        'export const b = pgTable("b", {});',
        "",
      ].join("\n"),
    });
    const findings = await findingsFor(root, "VP018");
    expect(findings.map((f) => f.message)).toEqual([
      'Drizzle table "b" has no migration that turns on Row Level Security',
    ]);
    expect(findings[0]?.line).toBe(2);
  });

  it("a comment that mentions .enableRLS() does not count", async () => {
    const root = makeProject({
      ...supabase,
      "src/schema.ts": '// TODO: call .enableRLS() and pgPolicy( later\nexport const b = pgTable("b", {});\n',
    });
    expect(await findingsFor(root, "VP018")).toHaveLength(1);
  });

  it("accepts a pgPolicy inside the table, a chained .enableRLS() on its own line, and .link()", async () => {
    const root = makeProject({
      ...supabase,
      "src/schema.ts": [
        'export const a = pgTable("a", { id: text("id") }, (t) => [pgPolicy("p", { for: "select" })]);',
        'export const b = pgTable("b", {',
        '  id: text("id"),',
        "})",
        "  .enableRLS();",
        'export const c = pgTable("c", {});',
        'pgPolicy("own", { for: "all" }).link(c);',
        "",
      ].join("\n"),
    });
    expect(await findingsFor(root, "VP018")).toEqual([]);
  });
});

describe("VP005 only in Supabase projects", () => {
  const sql = "create table public.notes (id int);\n";

  it("ignores plain SQL with no sign of Supabase", async () => {
    const root = makeProject({
      "package.json": '{"dependencies":{"pg":"8"}}\n',
      "migrations/001.sql": sql,
      "schema.sql": sql,
    });
    expect(await findingsFor(root, "VP005")).toEqual([]);
  });

  it("still flags SQL in a project that depends on Supabase, or that uses auth.uid() or the anon role", async () => {
    const withDep = makeProject({
      "package.json": '{"dependencies":{"@supabase/supabase-js":"2"}}\n',
      "db/schema.sql": sql,
    });
    expect(await findingsFor(withDep, "VP005")).toHaveLength(1);

    const withAuth = makeProject({
      "db/schema.sql": `${sql}create policy "own" on public.notes using (auth.uid() = id);\n`,
    });
    expect(await findingsFor(withAuth, "VP005")).toHaveLength(1);

    const withRole = makeProject({
      "db/schema.sql": `${sql}grant select on public.notes to anon;\n`,
    });
    expect(await findingsFor(withRole, "VP005")).toHaveLength(1);
  });

  it("does not count a Supabase word that only appears in a comment", async () => {
    const root = makeProject({ "db/schema.sql": `-- not for supabase, uses auth.uid() elsewhere\n${sql}` });
    expect(await findingsFor(root, "VP005")).toEqual([]);
  });
});

describe("VP010 sanitiser names", () => {
  it("flags unescaped and unsanitized values, and accepts real sanitisers", async () => {
    const root = makeProject({
      "a.js": [
        "el.innerHTML = unescapedHtml;",
        "el.innerHTML = unsanitizedBody;",
        "el.innerHTML = notSanitized;",
        "el.innerHTML = DOMPurify.sanitize(x);",
        "el.innerHTML = escapeHtml(x);",
        "el.innerHTML = sanitizedHtml;",
        "el.innerHTML = sanitizeHtml(x);",
        "",
      ].join("\n"),
    });
    const lines = (await findingsFor(root, "VP010")).map((f) => f.line);
    expect(lines).toEqual([1, 2, 3]);
  });
});

describe("VP006 plain string mentions", () => {
  it("ignores the name inside prose strings, keeps real uses and env lookups", async () => {
    const root = makeProject({
      "components/Help.tsx": [
        'const msg = "Never put SUPABASE_SERVICE_ROLE_KEY in the browser";',
        "const tip = `Set SUPABASE_SERVICE_ROLE_KEY on the server`;",
        "const a = process.env.SUPABASE_SERVICE_ROLE_KEY;",
        'const b = process.env["SUPABASE_SERVICE_ROLE_KEY"];',
        "",
      ].join("\n"),
    });
    expect((await findingsFor(root, "VP006")).map((f) => f.line)).toEqual([3, 4]);
  });
});

describe("comments are not code", () => {
  it("VP004 ignores a commented-out client", async () => {
    const root = makeProject({
      "components/ai.ts": "// const c = new OpenAI();\n/* new Anthropic() */\n",
    });
    expect(await findingsFor(root, "VP004")).toEqual([]);
  });

  it("VP002 ignores a commented-out public variable in code and in an env file", async () => {
    const root = makeProject({
      "src/a.ts": "// const k = process.env.NEXT_PUBLIC_API_SECRET;\nconst ok = 1;\n",
      ".env.local": "# NEXT_PUBLIC_API_SECRET=abc\nNEXT_PUBLIC_OTHER=1\n",
    });
    expect(await findingsFor(root, "VP002")).toEqual([]);
    const live = makeProject({
      "src/a.ts": "const k = process.env.NEXT_PUBLIC_API_SECRET;\n",
      ".env.local": "NEXT_PUBLIC_API_SECRET=abc\n",
    });
    expect((await findingsFor(live, "VP002")).map((f) => f.file).sort()).toEqual([".env.local", "src/a.ts"]);
  });

  it("blankComments hash mode keeps strings and triple-quoted text", () => {
    const py = 'x = "a # b"  # note\ny = """one # two\nthree""" # end\n';
    const out = blankComments(py, "hash");
    expect(out).toContain('"a # b"');
    expect(out).toContain("one # two\nthree");
    expect(out).not.toContain("note");
    expect(out).not.toContain("end");
    expect(out.length).toBe(py.length);
  });

  it("Python comments do not trigger VP009, VP012, VP013 or VP008", async () => {
    const root = makeProject({
      "app.py": [
        '# jwt.encode({}, "short")',
        '# cursor.execute(f"select * from t where id = {x}")',
        "# app.run(debug=True)",
        "# CORS(app)",
        "",
      ].join("\n"),
    });
    const result = await Promise.all(["VP008", "VP009", "VP012", "VP013"].map((id) => findingsFor(root, id)));
    expect(result.flat()).toEqual([]);
  });

  it("Python code still triggers them, including a triple-quoted SQL f-string with a # inside", async () => {
    const root = makeProject({
      "app.py": [
        'x = jwt.encode({}, "short")  # weak',
        'cursor.execute(f"""select * from t',
        '  where id = {x} # not a comment"""',
        ")",
        "app.run(debug=True)",
        "CORS(app)",
        "",
      ].join("\n"),
    });
    for (const id of ["VP008", "VP009", "VP012", "VP013"]) {
      expect(await findingsFor(root, id), id).toHaveLength(1);
    }
  });
});

describe("VP012 env values and test paths", () => {
  it("cuts an inline comment off a short env secret instead of letting it pad the length", async () => {
    const root = makeProject({
      ".env": "JWT_SECRET=short # change this before launch\nAUTH_SECRET='abc' # also short\n",
    });
    const findings = await findingsFor(root, "VP012");
    expect(findings.map((f) => f.line)).toEqual([1, 2]);
  });

  it("keeps a long value that merely contains a hash", async () => {
    const value = `${tok(20, 3)}#${tok(12, 5)}`;
    const root = makeProject({ ".env": `JWT_SECRET="${value}"\nAUTH_SECRET=${tok(24, 7)}  # fine\n` });
    expect(await findingsFor(root, "VP012")).toEqual([]);
  });

  it("lowers a hardcoded test secret in a test file to medium, and keeps app code high", async () => {
    const root = makeProject({
      "test/auth.test.ts": 'jwt.sign(payload, "test-secret");\n',
      "src/auth.ts": 'jwt.sign(payload, "test-secret");\n',
    });
    const bySeverity = Object.fromEntries(
      (await findingsFor(root, "VP012")).map((f) => [f.file, f.severity]),
    );
    expect(bySeverity).toEqual({ "test/auth.test.ts": "medium", "src/auth.ts": "high" });
  });

  it("applies the same test-path rule to VP004 and VP009", async () => {
    const root = makeProject({
      "tests/ai.ts": "new OpenAI({ dangerously§AllowBrowser: true });\n",
      "tests/db.ts": "db.query(`select * from t where id = ${id}`);\n",
    });
    expect((await findingsFor(root, "VP004")).map((f) => f.severity)).toEqual(["medium"]);
    expect((await findingsFor(root, "VP009")).map((f) => f.severity)).toEqual(["medium"]);
  });
});

describe("VP001 more providers", () => {
  const cases: [string, string][] = [
    ["xAI (Grok) API key", `${"xai"}-${tok(84, 3)}`],
    ["Groq API key", `${"gsk"}_${tok(56, 5)}`],
    ["Perplexity API key", `${"pplx"}-${tok(52, 7)}`],
    ["Replicate API token", `${"r8"}_${tok(40, 9)}`],
    ["AWS temporary access key", `${"AS"}${"IA"}${"ABCDEFGHJKLMNPQR".split("").reverse().join("")}`],
  ];

  it.each(cases)("finds a %s and masks it", async (label, key) => {
    const root = makeProject({ "src/key.ts": `export const KEY = "${key}";\n` });
    const [finding] = await findingsFor(root, "VP001");
    expect(finding?.message).toContain(label);
    expect(finding?.snippet).not.toContain(key);
  });

  it("rates a temporary AWS key high, not critical", async () => {
    const root = makeProject({ "src/key.ts": `const k = "${"AS"}${"IA"}ABCDEFGHJKLMNPQR";\n` });
    expect((await findingsFor(root, "VP001"))[0]?.severity).toBe("high");
  });

  it("does not flag short look-alikes", async () => {
    const root = makeProject({
      "src/a.ts": [
        `const a = "${"xai"}-${tok(20, 3)}";`,
        `const b = "${"gsk"}_${tok(20, 5)}";`,
        `const c = "${"r8"}_registerAllTheThings";`,
        `const d = "${"ASIA"}_PACIFIC_REGION_X";`,
        "",
      ].join("\n"),
    });
    expect(await findingsFor(root, "VP001")).toEqual([]);
  });
});

describe("VP004 more SDKs", () => {
  it("flags Google and Vercel AI SDK clients created in browser code", async () => {
    const root = makeProject({
      "components/a.tsx": [
        "const a = new GoogleGenAI({ apiKey });",
        "const b = createOpenAI({ apiKey });",
        "const c = createAnthropic({ apiKey });",
        "const d = new GoogleGenerativeAI(key);",
        "const e = createGoogleGenerativeAI({ apiKey });",
        "",
      ].join("\n"),
      "server/a.ts": "const a = new GoogleGenAI({ apiKey });\nconst b = createOpenAI({ apiKey });\n",
    });
    const findings = await findingsFor(root, "VP004");
    expect(findings.map((f) => f.file)).toEqual(Array(5).fill("components/a.tsx"));
    expect(findings[0]?.message).toBe("Google AI client created in a file the browser loads");
    expect(findings[1]?.message).toBe("OpenAI client created in a file the browser loads");
  });
});

describe("VP008 CORS context", () => {
  it("does not let withCredentials: true raise an unrelated wildcard", async () => {
    const root = makeProject({
      "a.ts": 'fetch(u, { withCredentials: true });\napp.use(cors({ origin: "*" }));\n',
    });
    const [finding] = await findingsFor(root, "VP008");
    expect(finding?.severity).toBe("medium");
  });

  it("still raises a wildcard to high with real credentials: true", async () => {
    const root = makeProject({ "a.ts": 'app.use(cors({ origin: "*", credentials: true }));\n' });
    expect((await findingsFor(root, "VP008"))[0]?.severity).toBe("high");
  });

  it("ignores origin: true and origin: * in files that have nothing to do with CORS", async () => {
    const root = makeProject({
      "theme.ts": 'const theme = { origin: true };\nconst o = { origin: "*" };\n',
    });
    expect(await findingsFor(root, "VP008")).toEqual([]);
  });

  it("still flags origin: true next to a cors import", async () => {
    const root = makeProject({
      "s.ts": 'import cors from "cors";\napp.use(cors({ origin: true }));\n',
    });
    expect(await findingsFor(root, "VP008")).toHaveLength(1);
  });
});

describe("second review follow-ups", () => {
  it("VP010 also sees through non_, not_ and no prefixes", async () => {
    const root = makeProject({
      "a.js": [
        "el.innerHTML = non_sanitized;",
        "el.innerHTML = not_escaped;",
        "el.innerHTML = noSanitize;",
        "el.innerHTML = sanitize(unescapedInput);",
        "",
      ].join("\n"),
    });
    expect((await findingsFor(root, "VP010")).map((f) => f.line)).toEqual([1, 2, 3]);
  });

  it("VP001 treats a letters-only r8_ token as a placeholder", async () => {
    const root = makeProject({
      "src/a.ts": `const t = "${"r8"}_${"abcdefghijklmnopqrstuvwxyzabcdefghijkl"}";\n`,
    });
    expect(await findingsFor(root, "VP001")).toEqual([]);
  });

  it("masks every Resend key shape VP001 finds", async () => {
    const key = `${"re"}_${tok(36, 11)}`;
    const root = makeProject({ "src/a.ts": `const k = "${key}";\n` });
    const [finding] = await findingsFor(root, "VP001");
    expect(finding).toBeDefined();
    expect(finding?.snippet).not.toContain(key);
  });

  it("VP009 skips a template whose only interpolation is placeholders", async () => {
    const root = makeProject({
      "server/db.js": [
        "db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`, ids);",
        "db.query(`SELECT * FROM t WHERE id = ${id}`);",
        "",
      ].join("\n"),
    });
    expect((await findingsFor(root, "VP009")).map((f) => f.line)).toEqual([2]);
  });

  it("VP006 sees optional chaining env lookups", async () => {
    const root = makeProject({
      "components/A.tsx": 'const b = process.env?.["SUPABASE_SERVICE_ROLE_KEY"];\n',
    });
    expect(await findingsFor(root, "VP006")).toHaveLength(1);
  });
});
