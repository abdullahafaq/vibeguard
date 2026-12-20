import { describe, expect, it } from "vitest";
import { isStringLiteral, isWeakSecret } from "../src/rules/web.js";
import { findingsFor, makeProject } from "./helpers.js";

// Risky patterns below are split with "§", which makeProject() removes. See test/helpers.ts.

describe("VP008 CORS open to every website", () => {
  it("flags wildcard origins in Express, headers, Python and config files", async () => {
    const root = makeProject({
      "server/index.js": "app.use(cors§());\n",
      "api/hello.ts": "res.setHeader('Access-Control-§Allow-Origin', '*');\n",
      "main.py": 'app.add_middleware(CORSMiddleware, allow_§origins=["*"])\n',
      "vercel.json":
        '{ "headers": [{ "source": "/api/(.*)", "headers": [{ "key": "Access-Control-§Allow-Origin", "value": "*" }] }] }\n',
    });
    const findings = await findingsFor(root, "VP008");
    expect(findings.map((f) => f.file).sort()).toEqual([
      "api/hello.ts",
      "main.py",
      "server/index.js",
      "vercel.json",
    ]);
    expect(findings.every((f) => f.severity === "medium")).toBe(true);
  });

  it("raises to high when credentials are allowed too", async () => {
    const root = makeProject({
      "server.ts": "app.use(cors({ origin§: true, credentials: true }));\n",
    });
    const findings = await findingsFor(root, "VP008");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.message).toContain("with credentials allowed");
  });

  it("does not flag an explicit list of origins", async () => {
    const root = makeProject({
      "server.ts": 'app.use(cors({ origin: ["https://my-app.com"], credentials: true }));\n',
      "api/x.ts": "res.setHeader('Access-Control-Allow-Origin', 'https://my-app.com');\n",
    });
    expect(await findingsFor(root, "VP008")).toEqual([]);
  });
});

describe("VP009 SQL built by gluing strings together", () => {
  it("flags template literals passed to query functions", async () => {
    const root = makeProject({
      "api/users.ts": "const rows = await db.query(`SEL§ECT * FROM users WHERE id = ${req.query.id}`);\n",
      "lib/prisma.ts": "await prisma.$queryRaw§Unsafe(`SEL§ECT * FROM posts WHERE slug = '${slug}'`);\n",
      "lib/knex.js": "knex.raw(`DEL§ETE FROM sessions WHERE user_id = ${id}`);\n",
    });
    const files = (await findingsFor(root, "VP009")).map((f) => f.file).sort();
    expect(files).toEqual(["api/users.ts", "lib/knex.js", "lib/prisma.ts"]);
  });

  it("flags string concatenation and Python f-strings", async () => {
    const root = makeProject({
      "db.js": 'const q = "SEL§ECT * FROM users WHERE email = \'" + email + "\'";\n',
      "app.py": 'cursor.execute(f"SEL§ECT * FROM users WHERE id = {user_id}")\n',
      "legacy.py": "cursor.execute(\"UPD§ATE users SET name = '%s'\" % name)\n",
    });
    const findings = await findingsFor(root, "VP009");
    expect(findings.map((f) => f.message).sort()).toEqual([
      "SQL query built by joining strings with +",
      "SQL query built with % or .format()",
      "SQL query built with an f-string",
    ]);
  });

  it("does NOT flag sql tagged templates or parameterised queries", async () => {
    const root = makeProject({
      "a.ts": "const users = await sql`SELECT * FROM users WHERE id = ${id}`;\n",
      "b.ts": "const posts = await prisma.$queryRaw`SELECT * FROM posts WHERE id = ${id}`;\n",
      "c.ts": 'await db.query("SELECT * FROM users WHERE id = $1", [id]);\n',
      "d.ts": "await db.execute(sql`DELETE FROM sessions WHERE id = ${id}`);\n",
      "e.py": 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n',
      "f.ts": 'const label = "Delete this item? " + name;\n',
    });
    expect(await findingsFor(root, "VP009")).toEqual([]);
  });
});

describe("VP010 code that runs or renders untrusted input", () => {
  it("flags eval, the Function constructor, raw HTML and v-html", async () => {
    const root = makeProject({
      "src/calc.js": "const result = ev§al(userInput);\nconst fn = new Func§tion('a', body);\n",
      "components/Post.tsx": "<div dangerouslySet§InnerHTML={{ __html: post.html }} />\n",
      "public/app.js": "el.inner§HTML = location.hash.slice(1);\n",
      "components/Note.vue": '<template><div v-§html="note.body"></div></template>\n',
    });
    const findings = await findingsFor(root, "VP010");
    expect(findings.map((f) => `${f.file}:${f.line}`)).toEqual([
      "components/Note.vue:1",
      "components/Post.tsx:1",
      "public/app.js:1",
      "src/calc.js:1",
      "src/calc.js:2",
    ]);
    expect(findings.every((f) => f.severity === "medium")).toBe(true);
  });

  it("does not flag literals or sanitised HTML", async () => {
    const root = makeProject({
      "a.js":
        'ev§al("1 + 1");\nel.inner§HTML = "";\nel.inner§HTML = "<b>hi</b>";\nconst x = page.evaluate(fn);\n',
      "b.tsx": "<div dangerouslySet§InnerHTML={{ __html: DOMPurify.sanitize(html) }} />\n",
      "c.vue": '<div v-§html="sanitize(body)"></div>\n',
      "d.js": "if (el.inner§HTML === other) {}\n",
    });
    expect(await findingsFor(root, "VP010")).toEqual([]);
  });

  it("isStringLiteral spots plain strings only", () => {
    expect(isStringLiteral('"hello"')).toBe(true);
    expect(isStringLiteral("'it\\'s'")).toBe(true);
    expect(isStringLiteral("`plain`")).toBe(true);
    expect(isStringLiteral("`hi ${name}`")).toBe(false);
    expect(isStringLiteral("userInput")).toBe(false);
    expect(isStringLiteral('"a" + b')).toBe(false);
  });
});

describe("VP012 weak or hardcoded auth secret", () => {
  it("flags hardcoded JWT secrets and default session secrets, without printing them", async () => {
    const root = makeProject({
      "auth.js": [
        "const token = jwt.§sign({ id: user.id, roles: ['a', 'b'] }, 'my-hardcoded-signing-key', { expiresIn: '1h' });",
        "app.use(session({ secret§: 'keyboard cat', resave: false }));",
      ].join("\n"),
      "auth.py": 'token = jwt.§encode(payload, "dev-secret-value", algorithm="HS256")\n',
      "lib/jose.ts": 'import { SignJWT } from "jose";\nconst key = new Text§Encoder().encode("short");\n',
    });
    const findings = await findingsFor(root, "VP012");
    expect(findings.map((f) => `${f.file}:${f.line}`)).toEqual([
      "auth.js:1",
      "auth.js:2",
      "auth.py:1",
      "lib/jose.ts:2",
    ]);
    for (const f of findings) {
      expect(f.snippet ?? "").not.toContain("my-hardcoded-signing-key");
      expect(f.snippet ?? "").not.toContain("keyboard cat");
    }
  });

  it("flags short or default auth secrets in .env files", async () => {
    const root = makeProject({
      ".env.local":
        'NEXTAUTH_SECRET="changeme"\nJWT_SECRET=abc123\nAUTH_SECRET=Zq8vR2kL9mN4pX7tW1yB6cD3fG5hJ0sA\n',
    });
    const findings = await findingsFor(root, "VP012");
    expect(findings.map((f) => f.message)).toEqual([
      "NEXTAUTH_SECRET is a well-known default",
      "JWT_SECRET is shorter than 16 characters",
    ]);
    expect(findings[0]?.snippet).toBe("NEXTAUTH_SECRET=••••••••");
  });

  it("does not flag secrets read from the environment, or example files", async () => {
    const root = makeProject({
      "auth.ts":
        "const token = jwt.§sign(payload, process.env.JWT_SECRET!);\nconst k = new Text§Encoder().encode('hi');\n",
      ".env.example": "NEXTAUTH_SECRET=\nJWT_SECRET=changeme\n",
    });
    expect(await findingsFor(root, "VP012")).toEqual([]);
  });

  it("isWeakSecret checks length and the default list", () => {
    expect(isWeakSecret("supersecret")).toBe(true);
    expect(isWeakSecret("Keyboard Cat")).toBe(true);
    expect(isWeakSecret("x".repeat(15))).toBe(true);
    expect(isWeakSecret("Zq8vR2kL9mN4pX7tW1yB6cD3")).toBe(false);
  });
});

describe("VP013 debug mode left on", () => {
  it("flags Django, Flask and Express debug settings", async () => {
    const root = makeProject({
      "mysite/settings.py": "import os\nDEB§UG = True\n",
      "app.py": "if __name__ == '__main__':\n    app.run(host='0.0.0.0', deb§ug=True)\n",
      ".env.production": "FLASK_§DEBUG=1\n",
      "server.js": "app.set('env', 'develop§ment');\n",
    });
    const findings = await findingsFor(root, "VP013");
    expect(findings.map((f) => `${f.file}:${f.line}`)).toEqual([
      ".env.production:1",
      "app.py:2",
      "mysite/settings.py:2",
      "server.js:1",
    ]);
  });

  it("does not flag debug read from the environment or set in development files", async () => {
    const root = makeProject({
      "mysite/settings.py": 'DEBUG = os.environ.get("DJANGO_DEBUG") == "1"\nif LOCAL:\n    DEBUG = True\n',
      "app.py": "app.run(debug=False)\n",
      ".env.development": "FLASK_§DEBUG=1\n",
    });
    expect(await findingsFor(root, "VP013")).toEqual([]);
  });
});

describe("false alarm fixes (VP009, VP010)", () => {
  it("does not flag SQL that only appends a number or a string literal", async () => {
    const root = makeProject({
      "num.ts": 'const q = "sel§ect * from t where a = " + 1;\ndb.query(q);\n',
      "str.ts": 'const q = "sel§ect * from t where a = $1" + " and b = $2";\ndb.query(q, [a, b]);\n',
      "direct.ts": 'db.query("sel§ect * from t where a = \'$1\'" + " and b = $2", [a, b]);\n',
    });
    expect(await findingsFor(root, "VP009")).toEqual([]);
  });

  it("still flags SQL joined to a variable, even after a number", async () => {
    const root = makeProject({
      "a.ts": 'const q = "sel§ect * from t where a = " + id;\ndb.query(q);\n',
      "b.ts": 'const q = "sel§ect * from t where a = " + 1 + id;\ndb.query(q);\n',
      "c.ts": 'const q = "sel§ect * from t where a = " + 1\n  + id;\ndb.query(q);\n',
    });
    const files = (await findingsFor(root, "VP009")).map((f) => f.file).sort();
    expect(files).toEqual(["a.ts", "b.ts", "c.ts"]);
  });

  it("ignores ev§al inside a string, but still flags it in code and in a template expression", async () => {
    const root = makeProject({
      "text.ts":
        'const a = "do not use ev§al here";\nconst b = \'ev§al(x)\';\nconst c = "run ev§al(code) carefully";\n',
      "code.ts": "ev§al(userInput);\n",
      "tpl.ts": "const t = `${ev§al(y)}`;\n",
    });
    const files = (await findingsFor(root, "VP010")).map((f) => f.file).sort();
    expect(files).toEqual(["code.ts", "tpl.ts"]);
  });
});
