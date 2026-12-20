import { fakeToken } from "../helpers.js";

/**
 * Fixture files that can't be committed as plain text: env files (the repo's own .gitignore would
 * drop them), other encodings, very large and binary files, key files, and one file full of
 * secret-shaped strings. Those are built at runtime, so no secret-shaped string is ever
 * committed whole. Keys are "kind/case", values map a project-relative path to the file's bytes.
 */

const anthropicKey = (seed: number): string => `${"sk-"}${"ant-"}api03-${fakeToken(64, seed)}3f2a`;

const utf16le = (text: string): Buffer =>
  Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);

const utf16be = (text: string): Buffer => {
  const body = Buffer.from(text, "utf16le");
  body.swap16();
  return Buffer.concat([Buffer.from([0xfe, 0xff]), body]);
};

const tok = (n: number, seed: number): string => fakeToken(n, seed);

const newSecretTypes = [
  `const mapsKey = "${"AI"}${"za"}${tok(35, 3)}";`,
  `const github = "${"github"}${"_pat_"}11${tok(40, 5)}";`,
  `const stripeTest = "${"sk_"}${"test_"}${tok(32, 7)}";`,
  `const webhook = "${"whsec"}${"_"}${tok(32, 9)}";`,
  `const resend = "${"re"}${"_"}${tok(8, 11)}_${tok(24, 13)}";`,
  `const sendgrid = "${"SG"}${"."}${tok(22, 15)}.${tok(43, 17)}";`,
  `const npmToken = "${"npm"}${"_"}${tok(36, 19)}";`,
  `const hfToken = "${"hf"}${"_"}${tok(34, 21)}";`,
  `const supabase = "${"sb_"}${"secret_"}${tok(32, 23)}";`,
  "",
].join("\n");

const serviceAccount = JSON.stringify(
  { type: "service_account", project_id: "demo-app", private_key: "redacted-for-the-fixture" },
  null,
  2,
);

export const GENERATED: Record<string, Record<string, string | Buffer>> = {
  "vulnerable/anthropic-key-in-code": {
    "src/lib/ai.ts": [
      'import Anthropic from "@anthropic-ai/sdk";',
      "",
      `export const client = new Anthropic({ apiKey: "${anthropicKey(41)}" });`,
      "",
    ].join("\n"),
  },
  "vulnerable/dockerfile-key": {
    Dockerfile: `FROM node:20\nENV ANTHROPIC_API_KEY=${anthropicKey(43)}\nCMD ["node", "server.js"]\n`,
  },
  "vulnerable/key-in-readme": {
    "README.md": `# Demo\n\nRun it with this key while testing:\n\n\`\`\`\nANTHROPIC_API_KEY=${anthropicKey(47)}\n\`\`\`\n`,
  },
  // A Firebase web config: its apiKey is public by design, so this case must stay clean.
  "safe/firebase-public-config": {
    "src/firebase.ts": [
      'import { initializeApp } from "firebase/app";',
      "",
      "export const app = initializeApp({",
      `  apiKey: "${"AI"}${"za"}${tok(35, 31)}",`,
      '  authDomain: "demo-app.firebaseapp.com",',
      '  projectId: "demo-app",',
      '  storageBucket: "demo-app.appspot.com",',
      "});",
      "",
    ].join("\n"),
  },
  "vulnerable/utf16-key": {
    "config.txt": utf16le(`# saved from Notepad\r\nANTHROPIC_API_KEY=${anthropicKey(5)}\r\n`),
  },
  "vulnerable/utf16-key-be": {
    "settings.txt": utf16be(`# exported\nkey: ${anthropicKey(9)}\n`),
  },
  "vulnerable/utf16-key-nobom": {
    "config.txt": Buffer.from(`# saved without a BOM\r\nANTHROPIC_API_KEY=${anthropicKey(5)}\r\n`, "utf16le"),
  },
  "vulnerable/large-file-key": {
    // About 1.6 MB of harmless lines, then a key. Over the 1 MB limit, under the 20 MB one.
    "public/bundle.js": `${"var filler = 1; // padding line to make this file big\n".repeat(30_000)}const key = "${anthropicKey(13)}";\n`,
  },
  "vulnerable/new-secret-types": {
    "src/services/keys.ts": newSecretTypes,
  },
  "vulnerable/key-files-in-project": {
    "firebase-adminsdk-abc12.json": `${serviceAccount}\n`,
    "release.keystore": Buffer.from([0xfe, 0xed, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01]),
  },
  "vulnerable/public-env-secret": {
    ".env.local":
      "VITE_GEMINI_API_KEY=AbCd1234efGh5678\nVITE_RESEND_API_KEY=Qw12ErTy34UiOp56\nVITE_SITE_NAME=Demo\n",
  },
  "vulnerable/env-not-ignored": {
    ".env": "DATABASE_URL=postgresql://localhost/app\nSESSION_NAME=app\n",
  },
  "vulnerable/wildcard-gitignore-gap": {
    ".env.production": "API_URL=https://api.demo.dev\n",
  },
  "safe/nested-gitignore": {
    "apps/web/.env": "API_URL=https://api.demo.dev\n",
  },
  "safe/root-gitignore-pattern": {
    ".env.local": "API_URL=https://api.demo.dev\n",
  },
  "safe/public-env-vars": {
    ".env.local": [
      "VITE_SUPABASE_URL=https://abc.supabase.co",
      "VITE_SUPABASE_ANON_KEY=public-anon-value",
      "VITE_STRIPE_PUBLISHABLE_KEY=pk_test_publicvalue",
      "VITE_FIREBASE_API_KEY=public-firebase-value",
      "NEXT_PUBLIC_GOOGLE_MAPS_API_KEY=public-maps-value",
      "EXPO_PUBLIC_OPENAI_MODEL=gpt-4o-mini",
      "",
    ].join("\n"),
  },
  "safe/binary-assets": {
    "logo.png": Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]),
    "fonts/inter.woff2": Buffer.from([0x77, 0x4f, 0x46, 0x32, 0x00, 0x01, 0x00, 0x00]),
    "data/blob.dat": Buffer.concat([Buffer.from([0, 1, 2, 3, 0]), Buffer.from(anthropicKey(21))]),
  },
  "safe/utf16-clean": {
    "notes-utf16.txt": utf16le("Meeting notes\r\nNothing secret in here at all.\r\n"),
  },
};
