import { describe, expect, it } from "vitest";
import { isHardcodedSecretValue, isPlaceholderValue, isSecretName } from "../src/rules/secrets.js";
import { constantString } from "../src/rules/web.js";
import { fakeToken, findingsFor, makeProject } from "./helpers.js";

// Every secret-shaped value is assembled at runtime, so none is ever written into the repo.
const tok = (n: number, seed: number): string => fakeToken(n, seed);
const googleKey = `${"AI"}${"za"}${tok(35, 3)}`;
const githubPat = `${"github"}${"_pat_"}11${tok(40, 5)}`;
const stripeTest = `${"sk_"}${"test_"}${tok(32, 7)}`;
const webhook = `${"whsec"}${"_"}${tok(32, 9)}`;
const resend = `${"re"}${"_"}${tok(8, 11)}_${tok(24, 13)}`;
const sendgrid = `${"SG"}${"."}${tok(22, 15)}.${tok(43, 17)}`;
const npmToken = `${"npm"}${"_"}${tok(36, 19)}`;
const hfToken = `${"hf"}${"_"}${tok(34, 21)}`;
const sbSecret = `${"sb_"}${"secret_"}${tok(32, 23)}`;
const dbUrl = (scheme: string, user: string, password: string, host: string): string =>
  `${scheme}${"://"}${user}:${password}@${host}/app`;

describe("new secret types (VP001)", () => {
  const cases: [string, string, string][] = [
    ["Google API key", googleKey, "high"],
    ["GitHub fine-grained token", githubPat, "critical"],
    ["Stripe test secret key", stripeTest, "medium"],
    ["Stripe webhook secret", webhook, "high"],
    ["Resend API key", resend, "critical"],
    ["SendGrid API key", sendgrid, "critical"],
    ["npm token", npmToken, "critical"],
    ["Hugging Face token", hfToken, "critical"],
    ["Supabase secret key", sbSecret, "critical"],
  ];

  it.each(cases)("finds a %s and masks it", async (label, key, severity) => {
    const root = makeProject({ "src/keys.ts": `const k = "${key}";\n` });
    const [finding, ...rest] = await findingsFor(root, "VP001");
    expect(rest).toEqual([]);
    expect(finding?.message).toBe(`${label} hardcoded in this file`);
    expect(finding?.severity).toBe(severity);
    expect(finding?.snippet).not.toContain(key);
    expect(finding?.snippet).toContain("••••");
  });

  it("does not flag a Google key inside a Firebase web config, which is public by design", async () => {
    const root = makeProject({
      "src/firebase.ts": `initializeApp({ apiKey: "${googleKey}", authDomain: "demo.firebaseapp.com" });\n`,
    });
    expect(await findingsFor(root, "VP001")).toEqual([]);
  });

  it("lowers a Google key used for Maps to medium", async () => {
    const root = makeProject({ "src/map.ts": `const mapsKey = "${googleKey}";\n` });
    const [finding] = await findingsFor(root, "VP001");
    expect(finding?.severity).toBe("medium");
  });

  it("ignores placeholder-looking values of the new types", async () => {
    const root = makeProject({
      "src/a.ts": [
        `const a = "${"hf"}${"_"}${"x".repeat(34)}";`,
        `const b = "${"npm"}${"_"}your_token_here_${"a1".repeat(10)}";`,
        `const c = "${"re"}${"_"}abcdefgh_${"abcdefghijklmnop"}";`,
        `const d = "${"re"}${"_"}compile_all_the_things_every_day_forever";`,
      ].join("\n"),
    });
    expect(await findingsFor(root, "VP001")).toEqual([]);
  });
});

describe("VP002 public env variables for every framework", () => {
  it.each([
    "VITE_GEMINI_API_KEY",
    "VITE_RESEND_API_KEY",
    "NEXT_PUBLIC_SENDGRID_API_KEY",
    "EXPO_PUBLIC_API_TOKEN",
    "PUBLIC_DB_PASSWORD",
    "REACT_APP_PRIVATE_KEY",
    "NUXT_PUBLIC_JWT_SECRET",
    "GATSBY_SERVICE_ROLE_KEY",
  ])("flags %s", async (name) => {
    const root = makeProject({ "src/x.ts": `const v = process.env.${name};\n` });
    expect(await findingsFor(root, "VP002")).toHaveLength(1);
  });

  it("isSecretName leaves publishable, anon and public-by-design names alone", () => {
    for (const rest of [
      "SUPABASE_ANON_KEY",
      "STRIPE_PUBLISHABLE_KEY",
      "FIREBASE_API_KEY",
      "GOOGLE_MAPS_API_KEY",
      "MAPBOX_TOKEN",
      "POSTHOG_KEY",
      "RECAPTCHA_SITE_KEY",
      "TURNSTILE_SITE_KEY",
      "API_URL",
      "OPENAI_MODEL",
    ]) {
      expect(isSecretName(rest), rest).toBe(false);
    }
    for (const rest of ["GEMINI_API_KEY", "RESEND_API_KEY", "ACCESS_TOKEN", "CLIENT_SECRET", "DB_PASSWORD"]) {
      expect(isSecretName(rest), rest).toBe(true);
    }
  });
});

describe("VP015 database password in a connection string", () => {
  it("flags remote databases with a real-looking password, for every database type", async () => {
    const pw = tok(18, 31);
    const root = makeProject({
      "src/pg.ts": `const a = "${dbUrl("postgres", "app", pw, "db.abcd.supabase.co:5432")}";\n`,
      "src/pg2.ts": `const a = "${dbUrl("postgresql", "app", pw, "aws-0.pooler.supabase.com")}";\n`,
      "src/my.ts": `const a = "${dbUrl("mysql", "app", pw, "mysql.example-host.io")}";\n`,
      "src/mongo.ts": `const a = "${dbUrl("mongodb+srv", "app", pw, "cluster0.abc12.mongodb.net")}";\n`,
      "src/redis.ts": `const a = "${dbUrl("redis", "default", pw, "redis-1234.cloud.redislabs.com:6379")}";\n`,
    });
    const findings = await findingsFor(root, "VP015");
    expect(findings.map((f) => f.file).sort()).toEqual([
      "src/mongo.ts",
      "src/my.ts",
      "src/pg.ts",
      "src/pg2.ts",
      "src/redis.ts",
    ]);
    expect(findings.every((f) => f.severity === "high")).toBe(true);
    expect(findings.every((f) => !f.snippet?.includes(pw))).toBe(true);
    expect(findings.find((f) => f.file === "src/pg.ts")?.message).toBe(
      "PostgreSQL connection string with a password hardcoded in this file",
    );
  });

  it("is critical in browser code", async () => {
    const root = makeProject({
      "components/Db.tsx": `"use client";\nconst a = "${dbUrl("postgres", "app", tok(18, 31), "db.abcd.supabase.co")}";\n`,
    });
    const [finding] = await findingsFor(root, "VP015");
    expect(finding?.severity).toBe("critical");
  });

  it("ignores local hosts, placeholders, env references and example files", async () => {
    const root = makeProject({
      "src/a.ts": [
        `const a = "${dbUrl("postgres", "postgres", "postgres", "localhost:5432")}";`,
        `const b = "${dbUrl("postgres", "app", tok(18, 31), "db")}";`,
        `const c = "${dbUrl("postgres", "user", "password", "db.example-host.io")}";`,
        `const d = "${dbUrl("postgres", "user", "[YOUR-PASSWORD]", "db.abcd.supabase.co")}";`,
        `const e = \`${dbUrl("postgres", "user", "${process.env.DB_PASSWORD}", "db.abcd.supabase.co")}\`;`,
        `const f = "${dbUrl("mysql", "user", "<password>", "db.abcd.supabase.co")}";`,
      ].join("\n"),
      ".env.example": `DATABASE_URL=${dbUrl("postgres", "u", tok(18, 31), "db.abcd.supabase.co")}\n`,
    });
    expect(await findingsFor(root, "VP015")).toEqual([]);
  });
});

describe("VP016 hardcoded password or secret in a variable", () => {
  it("flags real-looking values for password, secret, api_key and jwt_secret names", async () => {
    const v = tok(20, 41);
    const root = makeProject({
      "src/a.ts": [
        `const pass§word = "${v}";`,
        `const config = { api_key: "${v}", jwtSecret: "${v}", "client_secret": '${v}' };`,
      ].join("\n"),
      "app.py": `DB_PASS§WORD = "${v}"\nsecret_key = '${v}'\n`,
      "docker-compose.yml": `services:\n  db:\n    environment:\n      password: ${v}\n`,
      Dockerfile: `FROM node\nENV DB_PASS§WORD=${v}\n`,
    });
    const findings = await findingsFor(root, "VP016");
    expect(findings.map((f) => `${f.file}:${f.line}`).sort()).toEqual([
      "Dockerfile:2",
      "app.py:1",
      "app.py:2",
      "docker-compose.yml:4",
      "src/a.ts:1",
      "src/a.ts:2",
    ]);
    expect(findings.every((f) => f.severity === "high")).toBe(true);
    expect(findings.every((f) => !f.snippet?.includes(v))).toBe(true);
  });

  it("skips placeholders, env lookups, empty values, labels and low-entropy words", async () => {
    const root = makeProject({
      "src/a.ts": [
        'const pass§word = "changeme";',
        'const api_key = "your-key-here";',
        'const secret = "xxxxxxxxxxxxxxxx";',
        'const pass§word2 = "";',
        "const jwt_secret = process.env.JWT_SECRET;",
        'const pass§wordLabel = "Enter your password";',
        'const pass§word_hash = "9f86d081884c7d659a2feaa0c55ad015";',
        'const secret_name = "authenticated";',
        'const db_pass§word = "${DB_PASSWORD}";',
        'const token_secret = "aaaaaaaaaaaaaaaaaaaa";',
        '// const pass§word = "Zq8Lm2Xv9Rt4Wk7N";',
      ].join("\n"),
      "config.yml": "password: ${DB_PASSWORD}\nsecret: !Ref MySecret\napi_key: \n",
    });
    expect(await findingsFor(root, "VP016")).toEqual([]);
  });

  it("isHardcodedSecretValue and isPlaceholderValue agree on the edge cases", () => {
    expect(isHardcodedSecretValue(tok(20, 41))).toBe(true);
    expect(isHardcodedSecretValue("Tr0ub4dor&3xK9!")).toBe(true);
    expect(isHardcodedSecretValue("short")).toBe(false);
    expect(isHardcodedSecretValue("has some spaces in it")).toBe(false);
    expect(isHardcodedSecretValue("NEXT_PUBLIC_SOMETHING")).toBe(false);
    expect(isHardcodedSecretValue("/etc/ssl/private/key")).toBe(false);
    expect(isPlaceholderValue("<your-secret>")).toBe(true);
    expect(isPlaceholderValue("vault:secret/data/app")).toBe(true);
    expect(isPlaceholderValue("Zq8Lm2Xv9Rt4Wk7N")).toBe(false);
  });

  it("lowers the finding in tests", async () => {
    const root = makeProject({ "tests/login.ts": `const pass§word = "${tok(20, 41)}";\n` });
    const [finding] = await findingsFor(root, "VP016");
    expect(finding?.severity).toBe("medium");
  });
});

describe("VP014 key files", () => {
  it("flags firebase admin SDK files, service accounts by content, keystores and PEM keys", async () => {
    const sa = '{ "type": "service_account", "project_id": "demo", "private_key": "redacted" }\n';
    const root = makeProject({
      "keys/demo-firebase-adminsdk-abc12-0123456789.json": sa,
      "config/gcp.json": sa,
      "android/release.keystore": Buffer.from([0xfe, 0xed, 0xfe, 0xed, 0, 0]),
      "android/upload.jks": Buffer.from([0xfe, 0xed, 0xfe, 0xed, 0, 0]),
      "ios/cert.pfx": Buffer.from([0x30, 0x82, 0]),
      id_rsa: `${"-----BEGIN "}OPENSSH ${"PRIVATE KEY-----"}\nabc\n`,
      "tls/server.pem": `${"-----BEGIN "}${"PRIVATE KEY-----"}\nabc\n`,
    });
    const files = (await findingsFor(root, "VP014")).map((f) => f.file).sort();
    expect(files).toEqual([
      "android/release.keystore",
      "android/upload.jks",
      "config/gcp.json",
      "id_rsa",
      "ios/cert.pfx",
      "keys/demo-firebase-adminsdk-abc12-0123456789.json",
      "tls/server.pem",
    ]);
  });

  it("leaves ordinary JSON and example key files alone", async () => {
    const root = makeProject({
      "config/app.json": '{ "name": "demo", "private_key_id": "x" }\n',
      "service-account.example.json": '{ "type": "service_account", "private_key": "paste" }\n',
    });
    expect(await findingsFor(root, "VP014")).toEqual([]);
  });
});

describe("Supabase RLS (VP005, VP017, VP018)", () => {
  it("flags RLS switched off again in a later migration, and tracks the final state in filename order", async () => {
    const root = makeProject({
      "supabase/migrations/001_init.sql":
        "create table public.a (id int);\nalter table public.a enable row level security;\n",
      "supabase/migrations/002_debug.sql": "alter table public.a disable row level security;\n",
    });
    const [finding] = await findingsFor(root, "VP005");
    expect(finding?.message).toBe('Row Level Security is turned off again for table "public.a"');
    expect(finding?.file).toBe("supabase/migrations/002_debug.sql");

    const ordered = makeProject({
      "supabase/migrations/2_off.sql":
        "create table public.a (id int);\nalter table public.a disable row level security;\n",
      "supabase/migrations/10_on.sql": "alter table public.a enable row level security;\n",
    });
    expect(await findingsFor(ordered, "VP005")).toEqual([]);
  });

  it("forgets a table that was dropped", async () => {
    const root = makeProject({
      "m/1.sql": "create table public.tmp (id int);\n",
      "m/2.sql": "drop table if exists public.tmp;\n",
    });
    expect(await findingsFor(root, "VP005")).toEqual([]);
  });

  it("VP017 flags USING (true) and WITH CHECK (true) that let everyone change rows", async () => {
    const root = makeProject({
      "db/a.sql": [
        "create table public.docs (id int);",
        "alter table public.docs enable row level security;",
        'create policy "open" on public.docs for all using (true);',
        'create policy "open insert" on public.docs for insert to anon with check (true);',
        'create policy "read all" on public.docs for select using (true);',
      ].join("\n"),
    });
    const findings = await findingsFor(root, "VP017");
    expect(findings.map((f) => f.line)).toEqual([3, 4]);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.message).toContain("lets every user change rows (USING (true))");
    expect(findings[1]?.message).toContain("WITH CHECK (true)");
  });

  it("VP017 allows public read of public-looking tables, service_role policies and commented policies", async () => {
    const root = makeProject({
      "db/a.sql": [
        'create policy "read" on public.categories for select using (true);',
        'create policy "svc" on public.audit_log for all to service_role using (true);',
        '-- create policy "old" on public.docs for all using (true);',
        'create policy "mine" on public.docs for all using (auth.uid() = owner);',
        'create policy "private schema" on private.docs for all using (true);',
      ].join("\n"),
    });
    expect(await findingsFor(root, "VP017")).toEqual([]);
  });

  it("VP017 flags a read-everything policy on a private-looking table", async () => {
    const root = makeProject({
      "db/a.sql": 'create policy "read" on public.profiles for select using (true);\n',
    });
    const [finding] = await findingsFor(root, "VP017");
    expect(finding?.message).toContain("private data");
  });

  it("VP018 flags Drizzle and Prisma tables in a Supabase project with no RLS migration", async () => {
    const root = makeProject({
      "package.json": '{ "dependencies": { "@supabase/supabase-js": "2" } }\n',
      "src/schema.ts": 'export const t = pgTable("things", {});\nexport const u = pgTable("users", {});\n',
      "prisma/schema.prisma":
        'model Post {\n  id Int @id\n}\nmodel Mapped {\n  id Int @id\n  @@map("mapped_rows")\n}\n',
    });
    const findings = await findingsFor(root, "VP018");
    expect(findings.map((f) => f.message)).toEqual([
      'Prisma model "Post" has no migration that turns on Row Level Security',
      'Prisma model "Mapped" has no migration that turns on Row Level Security',
      'Drizzle table "things" has no migration that turns on Row Level Security',
      'Drizzle table "users" has no migration that turns on Row Level Security',
    ]);
    expect(findings.every((f) => f.severity === "medium")).toBe(true);
  });

  it("VP018 stays quiet without Supabase, with .enableRLS(), or when a migration handles the table", async () => {
    const plain = makeProject({
      "package.json": '{ "dependencies": { "drizzle-orm": "1" } }\n',
      "src/schema.ts": 'export const t = pgTable("things", {});\n',
    });
    expect(await findingsFor(plain, "VP018")).toEqual([]);

    const withRls = makeProject({
      "supabase/config.toml": "",
      "src/schema.ts": 'export const t = pgTable("things", {}).enableRLS();\n',
    });
    expect(await findingsFor(withRls, "VP018")).toEqual([]);

    const migrated = makeProject({
      "supabase/config.toml": "",
      "src/schema.ts": 'export const t = pgTable("things", {});\n',
      "supabase/migrations/1.sql":
        "create table public.things (id int);\nalter table public.things enable row level security;\n",
    });
    expect(await findingsFor(migrated, "VP018")).toEqual([]);
  });
});

describe("code patterns (VP009, VP010, VP012)", () => {
  it("VP009 flags SQL built in a variable and run later", async () => {
    const root = makeProject({
      "server/a.js": [
        "async function f(db, id, name, extra) {",
        "  const q1 = `sele§ct * from users where id = ${id}`;",
        "  await db.query(q1);",
        '  let q2 = "sele§ct * from users where name = \'" + name + "\'";',
        "  await db.execute(q2);",
        '  let q3 = "sele§ct * from users where 1 = 1";',
        '  q3 += " and role = " + extra;',
        "  await db.run(q3);",
        "  return db.all(`sele§ct * from t where id = ${id}`);",
        "}",
      ].join("\n"),
    });
    const findings = await findingsFor(root, "VP009");
    expect(findings.map((f) => f.line)).toEqual([2, 4, 6, 9]);
    expect(findings[0]?.message).toBe('SQL query built in "q1" by gluing in values, then run');
  });

  it("VP009 flags a Python f-string query that is built first and executed later", async () => {
    const root = makeProject({
      "app.py": 'query = f"SELECT * FROM users WHERE id = {user_id}"\ncursor.execute(query)\n',
    });
    expect(await findingsFor(root, "VP009")).toHaveLength(1);
  });

  it("VP009 ignores placeholder lists, parameters and variables that are never run", async () => {
    const root = makeProject({
      "server/a.js": [
        'const placeholders = ids.map(() => "?").join(",");',
        "const a = `sele§ct * from t where id in (${placeholders})`;",
        "db.all(a, ids);",
        'const b = "sele§ct * from t where id = $1";',
        "db.query(b, [id]);",
        "const c = `sele§ct * from t where id = ${id}`;",
        "console.log(c);",
      ].join("\n"),
    });
    expect(await findingsFor(root, "VP009")).toEqual([]);
  });

  it("VP010 flags insertAdjacentHTML and document.write with non-constant input only", async () => {
    const root = makeProject({
      "src/a.js": [
        'el.insertAdjacent§HTML("beforeend", html);',
        "document.wri§te(`<p>${name}</p>`);",
        "document.wri§teln(markup);",
        'el.insertAdjacent§HTML("beforeend", "<hr>");',
        'document.wri§te("<script src=a.js></script>");',
        'el.insertAdjacent§HTML("beforeend", DOMPurify.sanitize(html));',
      ].join("\n"),
    });
    const findings = await findingsFor(root, "VP010");
    expect(findings.map((f) => f.line)).toEqual([1, 2, 3]);
  });

  it("VP012 flags a JWT secret kept in a constant, in JavaScript, jose and Python", async () => {
    const root = makeProject({
      "server/a.js": 'const SECRET = "tutorial-phrase";\nconst t = jwt.si§gn({ a: 1 }, SECRET);\n',
      "server/b.ts":
        'import { SignJWT } from "jose";\nconst KEY = "another-phrase";\nconst k = new TextEncoder().encode(KEY);\n',
      "app.py": 'SECRET_KEY = "py-phrase"\ntoken = jwt.encode(payload, SECRET_KEY, algorithm="HS256")\n',
    });
    const findings = await findingsFor(root, "VP012");
    expect(findings.map((f) => f.file).sort()).toEqual(["app.py", "server/a.js", "server/b.ts"]);
    expect(findings.find((f) => f.file === "server/a.js")?.message).toBe(
      "JWT secret is stored in the constant SECRET in this file",
    );
    expect(findings.every((f) => !f.snippet?.includes("phrase"))).toBe(true);
  });

  it("VP012 ignores constants that read from the environment", async () => {
    const root = makeProject({
      "server/a.js": "const SECRET = process.env.JWT_SECRET;\nconst t = jwt.si§gn({ a: 1 }, SECRET);\n",
    });
    expect(await findingsFor(root, "VP012")).toEqual([]);
  });

  it("constantString finds string constants and nothing else", () => {
    expect(constantString('const A = "x1";', "A")).toBe("x1");
    expect(constantString("const A = process.env.X;", "A")).toBeNull();
    expect(constantString('A = "py"\n', "A", true)).toBe("py");
  });
});
