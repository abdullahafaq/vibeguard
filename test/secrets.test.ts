import { describe, expect, it } from "vitest";
import { isSecretName, isServiceRoleJwt, looksLikePlaceholder } from "../src/rules/secrets.js";
import { makeSnippet } from "../src/rules/util.js";
import { fakeToken, findingsFor, gitInit, hasGit, makeProject } from "./helpers.js";

// Secret-shaped strings are only ever assembled at runtime.
const anthropicKey = `${"sk-"}${"ant-"}api03-${fakeToken(80)}3f2a`;
const openaiKey = `${"sk-"}${"proj-"}${fakeToken(48, 11)}`;
const stripeKey = `${"sk_"}${"live_"}${fakeToken(24, 3)}`;
const awsKey = `${"AK"}${"IA"}${fakeToken(16, 5).toUpperCase()}`;
const githubToken = `${"gh"}${"p_"}${fakeToken(36, 13)}`;
const slackToken = `${"xo"}${"xb-"}1234567890-${fakeToken(24, 17)}`;
const pemHeader = (kind: string): string => `${"-----BEGIN "}${kind}${"PRIVATE KEY-----"}`;
const pemFooter = (kind: string): string => `${"-----END "}${kind}${"PRIVATE KEY-----"}`;
const pemBody = `${fakeToken(64, 19)}\n${fakeToken(64, 23)}`;

function jwt(payload: Record<string, unknown>): string {
  const enc = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${enc({ alg: "HS256", typ: "JWT" })}.${enc(payload)}.${fakeToken(43, 29)}`;
}

describe("VP001 secret key hardcoded in code", () => {
  it("finds an Anthropic key and never prints it in full", async () => {
    const root = makeProject({
      "src/lib/ai.ts": `const client = new Anthropic({ apiKey: "${anthropicKey}" });\n`,
    });
    const [finding, ...rest] = await findingsFor(root, "VP001");
    expect(rest).toHaveLength(0);
    expect(finding?.severity).toBe("critical");
    expect(finding?.file).toBe("src/lib/ai.ts");
    expect(finding?.line).toBe(1);
    expect(finding?.message).toBe("Anthropic API key hardcoded in this file");
    expect(finding?.snippet).toContain("sk-ant-••••••••3f2a");
    expect(finding?.snippet).not.toContain(anthropicKey);
  });

  it("masks keys before shortening long lines, so no middle part of a key leaks", () => {
    const line = `${"  ".repeat(4)}const client = new Anthropic({ apiKey: "${anthropicKey}", baseURL: "${"/".repeat(5)}x" });`;
    expect(line.length).toBeGreaterThan(120);
    const snippet = makeSnippet(line, line.indexOf("new Anthropic") + 1);
    expect(snippet).toContain("sk-ant-••••••••3f2a");
    // No run of 4 or more key characters may appear outside the masked form.
    const leftovers = snippet.replace("sk-ant-••••••••3f2a", "").match(/[A-Za-z0-9]{4,}/g) ?? [];
    for (const chunk of leftovers) expect(anthropicKey.slice(7, -4)).not.toContain(chunk);
  });

  it("says when the file is loaded by the browser", async () => {
    const root = makeProject({
      "components/Chat.tsx": `"use client";\nconst key = "${openaiKey}";\n`,
    });
    const findings = await findingsFor(root, "VP001");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toBe("OpenAI API key in a file the browser loads");
    expect(findings[0]?.line).toBe(2);
  });

  it("recognises Stripe, AWS, GitHub and Slack keys", async () => {
    const root = makeProject({
      "server/keys.js": [
        `const stripe = "${stripeKey}";`,
        `const aws = "${awsKey}";`,
        `const gh = "${githubToken}";`,
        `const slack = "${slackToken}";`,
      ].join("\n"),
    });
    const messages = (await findingsFor(root, "VP001")).map((f) => f.message);
    expect(messages).toEqual([
      "Stripe secret key hardcoded in this file",
      "AWS access key hardcoded in this file",
      "GitHub token hardcoded in this file",
      "Slack token hardcoded in this file",
    ]);
  });

  it("finds a private key block and a Supabase service_role JWT", async () => {
    const serviceRole = jwt({ iss: "supabase", ref: "abcdefghijkl", role: "service_role" });
    const root = makeProject({
      "scripts/deploy.py": `KEY = """${pemHeader("RSA ")}\n${pemBody}\n${pemFooter("RSA ")}"""\n`,
      "lib/admin.ts": `export const key = "${serviceRole}";\n`,
    });
    const findings = await findingsFor(root, "VP001");
    expect(findings.map((f) => f.message).sort()).toEqual([
      "Private key hardcoded in this file",
      "Supabase service_role key hardcoded in this file",
    ]);
    const jwtFinding = findings.find((f) => f.message.startsWith("Supabase"));
    expect(jwtFinding?.snippet).not.toContain(serviceRole);
  });

  it("ignores placeholder keys", async () => {
    const root = makeProject({
      "src/config.ts": [
        `const a = "${"sk-"}${"ant-"}api03-${"x".repeat(40)}";`,
        `const b = "${"sk-"}your_key_here_${"0123456789"}abc";`,
        `const c = "${"sk-"}${"proj-"}EXAMPLE${fakeToken(30)}";`,
        `const d = "${"sk-"}${"ant-"}${fakeToken(24)}...";`,
        `const e = "${"sk-"}REPLACE_WITH_YOUR_OWN_KEY_123";`,
        `const f = "${"sk-"}skeleton-loader-component-wrapper";`,
      ].join("\n"),
    });
    expect(await findingsFor(root, "VP001")).toEqual([]);
  });

  it("does not flag the Supabase anon JWT, env files, example files or a key header in docs", async () => {
    const anon = jwt({ iss: "supabase", ref: "abcdefghijkl", role: "anon" });
    const root = makeProject({
      "src/supabase.ts": `export const anon = "${anon}";\nconst key = process.env.ANTHROPIC_API_KEY;\n`,
      ".env.local": `ANTHROPIC_API_KEY=${anthropicKey}\n`,
      "config.example.js": `module.exports = { key: "${openaiKey}" };\n`,
      "docs/keys.md": `Your key file starts with ${pemHeader("")} and ends with the matching footer.\n`,
    });
    expect(await findingsFor(root, "VP001")).toEqual([]);
  });

  it("reports one finding per key per line", async () => {
    const root = makeProject({ "a.js": `const k = ["${anthropicKey}", "${anthropicKey}"];\n` });
    expect(await findingsFor(root, "VP001")).toHaveLength(1);
  });
});

describe("placeholder and JWT helpers", () => {
  it("looksLikePlaceholder catches the usual suspects", () => {
    expect(looksLikePlaceholder(`sk-${"x".repeat(30)}`, "", true)).toBe(true);
    expect(looksLikePlaceholder(`sk-your-key-${fakeToken(20)}`, "", true)).toBe(true);
    expect(looksLikePlaceholder(`sk-${fakeToken(30)}`, "...", true)).toBe(true);
    expect(looksLikePlaceholder(`sk-abcdefghijklmnopqrstuvwxyz`, "", true)).toBe(true);
    expect(looksLikePlaceholder(`sk-${fakeToken(30)}`, '";', true)).toBe(false);
  });

  it("isServiceRoleJwt decodes the payload", () => {
    const payload = (role: string): string => Buffer.from(JSON.stringify({ role })).toString("base64url");
    expect(isServiceRoleJwt(payload("service_role"))).toBe(true);
    expect(isServiceRoleJwt(payload("anon"))).toBe(false);
    expect(isServiceRoleJwt("not base64 at all")).toBe(false);
  });
});

describe("VP002 secret exposed through a public env variable", () => {
  it("flags a secret with a public prefix in a .env file and masks the value", async () => {
    const root = makeProject({ ".env.local": `NEXT_PUB§LIC_OPENAI_API_KEY=${openaiKey}\n` });
    const findings = await findingsFor(root, "VP002");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("critical");
    expect(findings[0]?.line).toBe(1);
    expect(findings[0]?.message).toContain("will be shipped to the browser");
    expect(findings[0]?.snippet?.startsWith(`${"NEXT_PUB"}LIC_OPENAI_API_KEY=sk-proj-••••••••`)).toBe(true);
    expect(findings[0]?.snippet).not.toContain(openaiKey);
  });

  it("flags public secret names used in code", async () => {
    const root = makeProject({
      "src/pay.ts": "const stripe = new Stripe(import.meta.env.VITE_§STRIPE_SECRET_KEY);\n",
      "app/db.ts": "const url = process.env.NEXT_PUB§LIC_DATABASE_URL;\n",
      "App.js": "const role = process.env.REACT_§APP_SUPABASE_SERVICE_ROLE_KEY;\n",
    });
    const files = (await findingsFor(root, "VP002")).map((f) => f.file).sort();
    expect(files).toEqual(["App.js", "app/db.ts", "src/pay.ts"]);
  });

  it("does NOT flag NEXT_PUBLIC_SUPABASE_ANON_KEY or other public-by-design values", async () => {
    const root = makeProject({
      ".env": [
        "NEXT_PUBLIC_SUPABASE_URL=https://abc.supabase.co",
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=public-anon-key",
        "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_123",
        "NEXT_PUBLIC_OPENAI_MODEL=gpt-4o-mini",
        "VITE_TASK_LIMIT=10",
        "NEXT_PUBLIC_ADMIN_EMAIL=me@example.com",
      ].join("\n"),
      "src/client.ts":
        "createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);\n",
    });
    expect(await findingsFor(root, "VP002")).toEqual([]);
  });

  it("isSecretName decides by the part after the prefix", () => {
    expect(isSecretName("OPENAI_API_KEY")).toBe(true);
    expect(isSecretName("SUPABASE_SERVICE_ROLE_KEY")).toBe(true);
    expect(isSecretName("SK_LIVE")).toBe(true);
    expect(isSecretName("ADMIN_TOKEN")).toBe(true);
    expect(isSecretName("SUPABASE_ANON_KEY")).toBe(false);
    expect(isSecretName("TASK_LIMIT")).toBe(false);
    expect(isSecretName("CLAUDE_MODEL")).toBe(false);
  });
});

describe("VP003 .env file can end up on GitHub", () => {
  it.skipIf(!hasGit)("is critical when git tracks the .env file", async () => {
    const root = makeProject({ ".env": "API_KEY=abc\n", ".gitignore": "node_modules\n" });
    gitInit(root, [".env"]);
    const findings = await findingsFor(root, "VP003");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("critical");
    expect(findings[0]?.message).toContain("is committed to git");
  });

  it.skipIf(!hasGit)("is high when git would pick the file up", async () => {
    const root = makeProject({ ".env.local": "API_KEY=abc\n", ".gitignore": "node_modules\n" });
    gitInit(root);
    const findings = await findingsFor(root, "VP003");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.message).toContain("is not in .gitignore");
  });

  it.skipIf(!hasGit)("is quiet when .gitignore covers the file, and for .env.example", async () => {
    const root = makeProject({
      ".env.local": "API_KEY=abc\n",
      ".env.example": "API_KEY=\n",
      ".gitignore": ".env*\n!.env.example\n",
    });
    gitInit(root, [".gitignore", ".env.example"]);
    expect(await findingsFor(root, "VP003")).toEqual([]);
  });

  it("falls back to reading .gitignore when there is no git repo", async () => {
    const open = makeProject({ ".env.production": "API_KEY=abc\n" });
    const openFindings = await findingsFor(open, "VP003");
    expect(openFindings).toHaveLength(1);
    expect(openFindings[0]?.severity).toBe("high");

    const covered = makeProject({ ".env.production": "API_KEY=abc\n", ".gitignore": ".env.*\n" });
    expect(await findingsFor(covered, "VP003")).toEqual([]);
  });
});

describe("VP014 private key or credentials file in the project", () => {
  it("flags SSH keys, PEM private keys, certificate bundles and service accounts", async () => {
    const root = makeProject({
      id_rsa: `${pemHeader("OPENSSH ")}\n${pemBody}\n`,
      "certs/server.key": `${pemHeader("")}\n${pemBody}\n`,
      "certs/bundle.p12": Buffer.from([0x30, 0x82, 0x00, 0x01, 0x02]),
      "service-account.json": `{ "type": "service_account", "private_key": "redacted" }\n`,
      "my-app-firebase-adminsdk-abc12.json": `{ "private_key": "redacted" }\n`,
    });
    const findings = await findingsFor(root, "VP014");
    expect(findings.map((f) => f.file).sort()).toEqual([
      "certs/bundle.p12",
      "certs/server.key",
      "id_rsa",
      "my-app-firebase-adminsdk-abc12.json",
      "service-account.json",
    ]);
    expect(findings.every((f) => f.snippet === undefined)).toBe(true);
  });

  it("does not flag public certificates, unrelated JSON or ignored files", async () => {
    const root = makeProject({
      "certs/cert.pem": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n",
      "credentials.json": `{ "client_id": "abc" }\n`,
      "id_rsa.pub": "ssh-ed25519 AAAA me@laptop\n",
      "secrets/id_ed25519": `${pemHeader("OPENSSH ")}\n${pemBody}\n`,
      ".gitignore": "secrets/\n",
    });
    expect(await findingsFor(root, "VP014")).toEqual([]);
  });

  it.skipIf(!hasGit)("is critical when the key file is committed", async () => {
    const root = makeProject({ "deploy.pem": `${pemHeader("RSA ")}\n${pemBody}\n` });
    gitInit(root, ["deploy.pem"]);
    const findings = await findingsFor(root, "VP014");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("critical");
    expect(findings[0]?.message).toContain("committed to git");
  });
});

describe("false alarm fixes (VP016)", () => {
  it("skips Stripe publishable keys, which are public by design", async () => {
    const test = `${"pk_"}${"test_"}${fakeToken(24, 3)}`;
    const live = `${"pk_"}${"live_"}${fakeToken(24, 5)}`;
    const root = makeProject({
      "src/a.ts": `const clientSecret = "${test}";\n`,
      "src/b.ts": `const clientSecret = "${live}";\n`,
    });
    expect(await findingsFor(root, "VP016")).toEqual([]);
  });

  it("skips a value that is just the word or a label for it, like a secret named after itself", async () => {
    const root = makeProject({
      "src/a.ts":
        "const a = { sec§ret: 'pass§word' };\nconst b = { pass§word: 'PasswordField' };\nconst c = { apiKey: 'apiKey' };\nconst d = { secret: 'secret_key' };\n",
    });
    expect(await findingsFor(root, "VP016")).toEqual([]);
  });

  it("still flags a real-looking secret", async () => {
    const root = makeProject({ "src/a.ts": `const dbPassword = "${fakeToken(20, 9)}";\n` });
    expect((await findingsFor(root, "VP016")).map((f) => f.file)).toEqual(["src/a.ts"]);
  });
});
