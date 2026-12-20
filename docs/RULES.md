# Rules

Every check vibepatrol runs, what it looks for, why you should care and how to fix it.

Rule ids (`VP001` to `VP018`) are stable. They will not be renamed or reused, so it is safe to put them in scripts and CI config.

You can also read any of these from your terminal:

```bash
npx vibepatrol explain VP005
npx vibepatrol rules
```

## Contents

| ID | Severity | Rule |
|---|---|---|
| [VP001](#vp001-secret-key-hardcoded-in-code) | critical | Secret key hardcoded in code |
| [VP002](#vp002-secret-exposed-through-a-public-env-variable) | critical | Secret exposed through a public env variable |
| [VP003](#vp003-env-file-can-end-up-on-github) | critical | .env file can end up on GitHub |
| [VP004](#vp004-ai-sdk-called-straight-from-the-browser) | high | AI SDK called straight from the browser |
| [VP005](#vp005-supabase-table-without-row-level-security) | high | Supabase table without Row Level Security |
| [VP006](#vp006-supabase-service-role-key-used-in-browser-code) | critical | Supabase service role key used in browser code |
| [VP007](#vp007-firebase-rules-let-anyone-read-or-write) | critical | Firebase rules let anyone read or write |
| [VP008](#vp008-cors-open-to-every-website) | medium | CORS open to every website |
| [VP009](#vp009-sql-built-by-gluing-strings-together) | high | SQL built by gluing strings together |
| [VP010](#vp010-code-that-runs-or-renders-untrusted-input) | medium | Code that runs or renders untrusted input |
| [VP011](#vp011-missing-or-thin-gitignore) | low | Missing or thin .gitignore |
| [VP012](#vp012-weak-or-hardcoded-auth-secret) | high | Weak or hardcoded auth secret |
| [VP013](#vp013-debug-mode-left-on) | medium | Debug mode left on |
| [VP014](#vp014-private-key-or-credentials-file-in-the-project) | critical | Private key or credentials file in the project |
| [VP015](#vp015-database-password-hardcoded-in-a-connection-string) | high | Database password hardcoded in a connection string |
| [VP016](#vp016-hardcoded-password-or-secret-in-a-variable) | high | Hardcoded password or secret in a variable |
| [VP017](#vp017-supabase-policy-that-lets-everyone-in) | high | Supabase policy that lets everyone in |
| [VP018](#vp018-orm-table-without-row-level-security) | medium | ORM table without Row Level Security |

## Severity levels

| Severity | What it means |
|---|---|
| critical | Someone can take your money or your data today. Fix before you deploy anything. |
| high | A real hole that is one small step away from being abused. Fix this week. |
| medium | Risky, and often fine in development, but should not reach production as it is. |
| low | Hygiene. Not a hole on its own, but it makes the bad ones more likely. |

By default `vibepatrol` exits with code 1 when it finds anything at **high** or above. Change that with `--fail-on`.

## What "client-side" means here

Several rules care about whether a file ends up in the browser. A key in a server file is a problem; the same key in a file the browser downloads is a disaster.

vibepatrol can't run your bundler, so it uses a simple, predictable guess. Only JavaScript-family files (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.vue`, `.svelte`, `.astro`, `.html`) can count as client-side. Python, Go, SQL and so on never do. For those files, in this order:

1. **Server markers win.** The file is server-side if it sits in a folder called `api/`, `server/` or `functions/` (which covers `supabase/functions/`), is named `*.server.*` or `+server.*`, is a Next.js `route.ts` or `middleware.ts`, is a `*.config.*` file, or starts with `"use server"`.
2. A file with the `"use client"` directive is client-side.
3. In a Next.js project (`next` in `package.json`, or a `next.config.*` file), files in the top-level `app/` or `src/app/` folder are Server Components unless they have `"use client"`, so they are not client-side.
4. Files under `app/`, `pages/`, `components/` (including `src/components/`) or `public/` are client-side.
5. Any `.jsx`, `.tsx`, `.vue` or `.svelte` file is client-side.
6. In a Vite or Create React App project (it has a `vite.config.*` file, or `vite` or `react-scripts` in `package.json`), everything under `src/` is client-side.

It's a guess, so it can be wrong in both directions. If a finding says "a file the browser loads" and you know it isn't, see [Silencing a finding](#silencing-a-finding).

## Silencing a finding

There are two ways, and both are deliberate so they show up in code review.

**Skip a whole rule** for one run:

```bash
npx vibepatrol --ignore VP008,VP013
```

**Skip files or folders** for every run by adding a `.vibepatrolignore` file to the root of the project you scan. It uses the common parts of `.gitignore` syntax: `*`, `?`, `**`, a trailing `/` for folders and `!` to re-include.

```gitignore
# comments and blank lines are fine
fixtures/
**/*.test.ts
scripts/seed-*.js
```

| Pattern | Matches |
|---|---|
| `fixtures/` | any folder called `fixtures`, and everything in it |
| `*.snap` | any file ending in `.snap` |
| `**/legacy/**` | anything inside any `legacy` folder |
| `/scripts/seed.js` | only that exact file at the root (a pattern with a `/` in it is anchored to the root) |
| `!src/auth.test.ts` | scan this file again even though `**/*.test.ts` skipped it (this can't undo a skipped folder) |

> [!WARNING]
> Silencing a real secret does not make it safe. If a key was ever committed, rotate it. See [I leaked a key, what now?](I-LEAKED-A-KEY.md)

---

## VP001: Secret key hardcoded in code

**Severity** critical · **Category** secrets

### What it catches

A real secret key written straight into a source file. vibepatrol recognises:

| Provider | Looks like |
|---|---|
| Anthropic | `sk-ant-...` |
| OpenAI | `sk-...` or `sk-proj-...` |
| Stripe secret and restricted keys | `sk_live_...`, `rk_live_...` |
| AWS access key | `AKIA` followed by 16 characters |
| AWS temporary access key (high, not critical, because it expires) | `ASIA` followed by 16 characters |
| GitHub tokens | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` |
| Slack tokens | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-` |
| xAI (Grok) | `xai-` followed by at least 80 characters |
| Groq | `gsk_` followed by at least 52 characters |
| Perplexity | `pplx-` followed by at least 48 characters |
| Replicate | `r8_` followed by at least 37 characters |
| Private keys | a PEM `BEGIN ... PRIVATE KEY` block (RSA, EC, OpenSSH, DSA, encrypted or plain) followed by real key data |
| Supabase service role key | a JWT whose payload says `"role":"service_role"` |

It reads source and config files in most languages, plus Markdown and `.txt` files (keys get pasted into READMEs too). It skips lockfiles, minified bundles and files with `.example`, `.sample` or `.template` in the name. `.env` files are supposed to hold secrets, so they are handled by [VP002](#vp002-secret-exposed-through-a-public-env-variable) and [VP003](#vp003-env-file-can-end-up-on-github) instead. Obvious placeholders are skipped: values with words like `xxxx`, `your_`, `example`, `replace`, `placeholder` or `dummy` in them, long runs of the same character, or a key that trails off into `...` or `<`.

If the file is [client-side](#what-client-side-means-here), the message says so: "...in a file the browser loads". That one is the worst case.

vibepatrol never prints the full key. Output shows the known prefix and the last four characters, like `sk-ant-••••••••3f2a`.

### Why it matters

Anyone who can see the code can copy the key and use it as you. If the file is shipped to the browser, that is literally everyone who opens your site: they press F12 and it's there. If it's pushed to a public GitHub repo, bots find it within minutes. Either way you get the bill, or someone gets into your account.

### How to fix

1. **Rotate the key first.** Assume it's already been copied. [I leaked a key, what now?](I-LEAKED-A-KEY.md) has links for every provider.
2. Put the new key in an environment variable (`.env.local`, or your host's dashboard) and make sure `.env*` is in `.gitignore`.
3. Read it on the server only. If the browser needs the result, add a small server route that makes the call for it.

Bad:

```ts
// src/lib/ai.ts (bundled into the browser)
const client = new Anthropic({ apiKey: "sk-ant-••••••••3f2a" });
```

Good:

```ts
// app/api/chat/route.ts (runs on the server)
import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });

export async function POST(req: Request) {
  const { prompt } = await req.json();
  const reply = await client.messages.create({ /* ... */ });
  return Response.json(reply);
}
```

### How to silence

Only for test fixtures or deliberately fake keys: add the file or folder to `.vibepatrolignore`, or run with `--ignore VP001`.

---

## VP002: Secret exposed through a public env variable

**Severity** critical · **Category** secrets

### What it catches

A secret-looking variable that uses a "public" prefix. Frameworks copy these into the JavaScript bundle on purpose, so every visitor gets them.

It looks in `.env*` files and in code for names that start with one of these prefixes:

`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`

...and where the rest of the name looks secret:

- it contains `SECRET`, `SERVICE_ROLE`, `PRIVATE`, `PASSWORD`, `DATABASE_URL`, `DB_PASSWORD`, `API_SECRET`, `JWT_SECRET` or `STRIPE_SECRET`, or
- it has `SK` as a whole word (like `NEXT_PUBLIC_STRIPE_SK`), or
- it names `OPENAI`, `ANTHROPIC`, `CLAUDE` or `ADMIN` **and** also says `KEY`, `TOKEN`, `SECRET` or `PASSWORD`. So `NEXT_PUBLIC_OPENAI_API_KEY` is flagged but `NEXT_PUBLIC_OPENAI_MODEL` is not.

Names that are meant to be public, like `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`, are not flagged.

### Why it matters

The prefix is an instruction to your framework: "put this value in the browser bundle". It doesn't matter that it lives in `.env.local` and that file is gitignored. Once you build, the value is sitting in a `.js` file anyone can download. This is the single most common way AI-built apps leak keys, because "it didn't work until I added `NEXT_PUBLIC_`" is an easy fix to accept.

### How to fix

1. Rotate the key. It has been public since your last deploy.
2. Remove the public prefix, so the variable is server-only.
3. Move the code that uses it to a server route, API handler or server action.

Bad:

```bash
# .env.local
NEXT_PUBLIC_OPENAI_API_KEY=sk-proj-••••••••9c1d
```

Good:

```bash
# .env.local
OPENAI_API_KEY=sk-proj-••••••••9c1d
```

```ts
// app/api/summarise/route.ts (server only)
const apiKey = process.env.OPENAI_API_KEY;
```

| Framework | Public prefix | Read server-only values in |
|---|---|---|
| Next.js | `NEXT_PUBLIC_` | route handlers, server actions, server components |
| Vite | `VITE_` | a separate backend or serverless function |
| Expo | `EXPO_PUBLIC_` | a backend; never ship secrets in a mobile app |
| Nuxt | `NUXT_PUBLIC_` | `server/` routes via `useRuntimeConfig()` |

### How to silence

If the value really is public (rare with these names), rename the variable so it doesn't look like a secret. Otherwise `--ignore VP002`.

---

## VP003: .env file can end up on GitHub

**Severity** critical (committed) or high (not ignored) · **Category** secrets

### What it catches

Real env files (`.env`, `.env.local`, `.env.production`, `.env.development` and so on) that git is not protecting. Template files (`.env.example`, `.env.sample`, `.env.template`) are fine and are skipped.

| Situation | Severity |
|---|---|
| The file is already tracked by git (committed) | critical |
| The file isn't committed yet, but git isn't ignoring it, so the next `git add .` will pick it up | high |
| No git repo yet: no pattern in `.gitignore` covers it | high |

When a git repo exists, vibepatrol asks git itself (`git ls-files` and `git check-ignore`) instead of guessing.

### Why it matters

`.env` files are where your real keys live. Once one is committed it's in your history forever, even if you delete it in the next commit. On a public repo, automated scrapers pick up keys from new commits within minutes.

### How to fix

If it isn't committed yet, add it to `.gitignore`:

```gitignore
.env
.env.*
!.env.example
```

If it **is** committed:

```bash
git rm --cached .env.local          # stop tracking it, keep your local copy
echo ".env*" >> .gitignore
echo "!.env.example" >> .gitignore
git commit -m "Stop tracking env file"
```

Then **rotate every key that was in it**. Removing the file does not remove it from history. [I leaked a key, what now?](I-LEAKED-A-KEY.md) covers rotation and cleaning history.

### How to silence

Add the file to `.gitignore` (that's the fix). If it's a deliberately fake file used in tests, add it to `.vibepatrolignore`.

---

## VP004: AI SDK called straight from the browser

**Severity** high · **Category** ai

### What it catches

- `dangerouslyAllowBrowser: true` anywhere in your source.
- `new OpenAI(...)`, `new Anthropic(...)`, `new GoogleGenAI(...)`, `new GoogleGenerativeAI(...)` or the Vercel AI SDK helpers `createOpenAI(...)`, `createAnthropic(...)` and `createGoogleGenerativeAI(...)` in a [client-side](#what-client-side-means-here) file.

### Why it matters

To call an AI API from the browser, the browser needs your API key. That means every visitor has it too. The SDKs block this by default and make you type `dangerouslyAllowBrowser` to switch the block off; the name is the warning. Someone copies the key, runs their own workload on it, and you pay.

### How to fix

Make the call from a server route and have the browser call your route instead.

Bad:

```tsx
"use client";
import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});
```

Good:

```ts
// app/api/chat/route.ts
import OpenAI from "openai";

const openai = new OpenAI(); // reads OPENAI_API_KEY on the server

export async function POST(req: Request) {
  const { messages } = await req.json();
  const completion = await openai.chat.completions.create({ model: "...", messages });
  return Response.json(completion);
}
```

```tsx
// in your component
const res = await fetch("/api/chat", { method: "POST", body: JSON.stringify({ messages }) });
```

While you're there, add a usage limit or rate limit to that route so one person can't run up your bill through it.

### How to silence

If the user supplies their own key in the browser (a "bring your own key" app) and you never ship yours, this is expected. Use `--ignore VP004` or add the file to `.vibepatrolignore`.

---

## VP005: Supabase table without Row Level Security

**Severity** high · **Category** database

### What it catches

Tables in the `public` schema that never get Row Level Security (RLS) switched on. vibepatrol reads the `.sql` files that belong to a Supabase project (it has a `supabase/` folder, depends on `@supabase/*`, has a Supabase env variable, or the SQL itself uses `auth.uid()`, the `anon` or `authenticated` roles or the `storage` schema), including `supabase/migrations/`. Plain Postgres, MySQL or SQLite schemas are left alone. It collects every `create table` and every `alter table ... enable row level security`, and reports tables that have the first but not the second. A table with no schema prefix counts as `public`. It handles `if not exists`, quoted names, SQL comments and any letter case.

Tables in other schemas aren't reported, because Supabase only exposes `public` through its API by default.

The line number points at the `create table` statement.

### Why it matters

Supabase gives your frontend a public "anon" key, and that's fine **only** because RLS decides what each user can see. With RLS off, anyone with the anon key (so anyone who opens your site) can read, change and delete every row in that table using the Supabase API directly. No hacking needed, just a `fetch`.

### How to fix

Turn RLS on, then add policies for what users are allowed to do. With RLS on and no policies, nobody can access the table through the API, which is a safe starting point.

Bad:

```sql
create table public.todos (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  task text
);
```

Good:

```sql
create table public.todos (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  task text
);

alter table public.todos enable row level security;

create policy "own rows" on public.todos
  for all using (auth.uid() = user_id);
```

Docs: [Supabase Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)

### How to silence

If the table is never reachable through the Supabase API (for example you removed `public` from the exposed schemas), add the migration to `.vibepatrolignore` or run with `--ignore VP005`. Tables in other schemas aren't flagged in the first place.

---

## VP006: Supabase service role key used in browser code

**Severity** critical · **Category** database

### What it catches

`SUPABASE_SERVICE_ROLE`, `SERVICE_ROLE_KEY` or `service_role` mentioned in a [client-side](#what-client-side-means-here) file.

### Why it matters

The service role key is the master key for your Supabase project. It skips Row Level Security completely. Anyone who gets it can read, change or delete all of your data, including every user's private rows. It must never leave your server.

### How to fix

1. Rotate the key in the Supabase dashboard (see [I leaked a key, what now?](I-LEAKED-A-KEY.md)).
2. In browser code, use the anon (publishable) key and rely on RLS policies.
3. If you genuinely need admin powers, do that work in a server route, an Edge Function or a server action.

Bad:

```ts
// components/AdminPanel.tsx
const supabase = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);
```

Good:

```ts
// components/AdminPanel.tsx (browser: anon key + RLS)
const supabase = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
```

```ts
// app/api/admin/route.ts (server only)
const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);
```

### How to silence

If the client-side guess is wrong and the file only runs on the server, rename it to `*.server.ts` or move it under `server/`, which also makes the intent clear to the next person. Otherwise `--ignore VP006`.

---

## VP007: Firebase rules let anyone read or write

**Severity** critical · **Category** database

### What it catches

- In `firestore.rules`, `storage.rules` and other `*.rules` files: `allow read`, `allow write` or `allow read, write` with `if true`, with no condition at all, or with the "test mode" date check (`if request.time < timestamp.date(...)`), which leaves everything open until that date.
- In `database.rules.json` (Realtime Database): `".read": true` or `".write": true` at any level.

### Why it matters

Firebase's "test mode" rules let anyone on the internet read and overwrite your whole database. Your web config (including the API key) is public by design, so these rules are the only thing standing between a stranger and your data. People find open Firebase databases with scripts all the time.

### How to fix

Only let signed-in users touch their own data.

Bad:

```js
// firestore.rules
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
```

Good:

```js
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId}/{document=**} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
  }
}
```

For the Realtime Database:

```json
{
  "rules": {
    "users": {
      "$uid": {
        ".read": "auth != null && auth.uid === $uid",
        ".write": "auth != null && auth.uid === $uid"
      }
    }
  }
}
```

Docs: [Firebase Security Rules](https://firebase.google.com/docs/rules)

### How to silence

If some data really is public read-only (like a list of blog posts), scope the open rule to that one path and keep writes locked down. If the rules file is only used by the local emulator, add it to `.vibepatrolignore`.

---

## VP008: CORS open to every website

**Severity** medium (high with credentials) · **Category** web

### What it catches

- `Access-Control-Allow-Origin: *` set by hand.
- `cors()` with no options (the Express `cors` package allows every origin by default).
- `origin: "*"` or `origin: true` in CORS config.
- Python: FastAPI `allow_origins=["*"]`, Flask-CORS `CORS(app)` with no options, Django `CORS_ALLOW_ALL_ORIGINS = True`.

If the same file also allows credentials (`credentials: true`, `Access-Control-Allow-Credentials: true`, `allow_credentials=True` or `supports_credentials=True`), the severity goes up to **high**.

### Why it matters

CORS decides which websites are allowed to call your API from a visitor's browser. `*` means any website at all. For a truly public API that's fine. For an API that uses cookies or sessions, it lets a random site make requests as your logged-in user, which is how account takeovers happen.

### How to fix

List the origins you actually use.

Bad:

```ts
import cors from "cors";
app.use(cors());
```

Good:

```ts
import cors from "cors";
app.use(
  cors({
    origin: ["https://myapp.com", "http://localhost:3000"],
    credentials: true,
  }),
);
```

### How to silence

If it's a public, read-only API with no cookies or auth, `*` is a reasonable choice. Run with `--ignore VP008`, or add that file to `.vibepatrolignore`.

---

## VP009: SQL built by gluing strings together

**Severity** high · **Category** web

### What it catches

SQL queries built from user values with string building, then sent to the database:

- A template literal starting with `SELECT`, `INSERT`, `UPDATE` or `DELETE` that contains `${...}`, passed to `.query(`, `.execute(`, `.raw(`, `sql.unsafe(`, `$queryRawUnsafe(` or `$executeRawUnsafe(`.
- `"SELECT ... " + something` string concatenation.
- Python: `cursor.execute(f"SELECT ... {x}")`, and queries built with `%` or `.format()` inside `execute(...)`.

Tagged templates such as postgres.js `` sql`...` `` and Prisma `` $queryRaw`...` `` are **not** flagged. They turn `${}` into safe parameters for you.

### Why it matters

This is SQL injection, one of the oldest bugs on the web and still one of the most common. If a user can type `' OR 1=1 --` into a search box and that text goes straight into your SQL, they can read other people's data or delete tables.

### How to fix

Use parameters. The database driver sends the values separately, so they can never change the query.

Bad:

```ts
const rows = await db.query(`SELECT * FROM users WHERE email = '${email}'`);
```

Good:

```ts
// node-postgres
const rows = await db.query("SELECT * FROM users WHERE email = $1", [email]);

// postgres.js / Prisma tagged templates are parameterised for you
const rows = await sql`SELECT * FROM users WHERE email = ${email}`;
```

Python:

```python
# bad
cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
# good
cur.execute("SELECT * FROM users WHERE email = %s", (email,))
```

### How to silence

If the interpolated value is a constant you control (like a table name from a fixed list), `--ignore VP009` or add the file to `.vibepatrolignore`. Better still, keep the allow-list check right next to the query so a reviewer can see it's safe.

---

## VP010: Code that runs or renders untrusted input

**Severity** medium · **Category** web

### What it catches

- `eval(...)` called with something other than a plain string literal.
- `new Function(...)`.
- React `dangerouslySetInnerHTML={{ __html: ... }}` with a non-literal value.
- `.innerHTML = ...` or `.outerHTML = ...` with a non-literal value.
- Vue `v-html=` (in `.vue` and `.html` files).

Values that visibly go through a sanitiser (anything with `sanitize`, `sanitise`, `purify` or `escape` in it, like `DOMPurify.sanitize(html)`) are not flagged.

### Why it matters

These run text as code, or put text into the page as raw HTML. If any of that text comes from a user, a URL, a database row or an AI model's reply, someone can inject a `<script>` and run code in your other users' browsers: steal their session, post as them, or redirect them somewhere nasty. This is called cross-site scripting (XSS).

### How to fix

Render text as text. If you really need HTML (say, from Markdown or an AI reply), sanitise it first.

Bad:

```tsx
<div dangerouslySetInnerHTML={{ __html: comment.body }} />
```

Good:

```tsx
<div>{comment.body}</div>
```

Good, when you need HTML:

```tsx
import DOMPurify from "dompurify";

<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
```

And instead of `eval`, use `JSON.parse` for data, or a lookup table for "run one of these functions".

### How to silence

If the value is something you fully control (a constant, or already sanitised a few lines up), `--ignore VP010` or add the file to `.vibepatrolignore`.

---

## VP011: Missing or thin .gitignore

**Severity** low · **Category** repo

### What it catches

- No `.gitignore` at the project root (when there's a git repo or a `package.json`).
- A `.gitignore` that doesn't cover `node_modules` in a project with a `package.json`.
- A `.gitignore` with no `.env` pattern at all.

### Why it matters

On its own this doesn't leak anything. But it's how the dangerous ones happen: one `git add .` and your `.env` file (with every key you own) is on GitHub, along with thousands of `node_modules` files.

### How to fix

A good starting `.gitignore` for a JavaScript project:

```gitignore
node_modules/
.env
.env.*
!.env.example
dist/
.next/
.DS_Store
```

GitHub keeps templates for most languages at [github/gitignore](https://github.com/github/gitignore).

### How to silence

`--ignore VP011`.

---

## VP012: Weak or hardcoded auth secret

**Severity** high · **Category** secrets

### What it catches

- `jwt.sign(...)`, `jwt.verify(...)`, `jwt.encode(...)` or `jwt.decode(...)` with the secret written as a string literal.
- `new TextEncoder().encode("...")` used to build a `jose` secret from a string literal.
- `secret: "..."` set to a well-known weak value: `secret`, `changeme`, `keyboard cat`, `mysecret`, `password`, `123456` or `supersecret` (common in `express-session` and NextAuth setups).
- `NEXTAUTH_SECRET`, `AUTH_SECRET`, `JWT_SECRET` or `SESSION_SECRET` in a `.env*` file with a value shorter than 16 characters or a well-known default (the list above plus a few more, like `test` and `dev`).

### Why it matters

This secret is what proves a login token or session cookie is real. If someone knows it (because it's in your code, or because it's `keyboard cat` from the tutorial), they can mint their own tokens and log in as any user, including admins.

### How to fix

Generate a long random value, keep it in an env variable, and read it on the server.

```bash
openssl rand -base64 32
```

Bad:

```ts
const token = jwt.sign({ userId }, "mysecret");
```

Good:

```ts
const token = jwt.sign({ userId }, process.env.JWT_SECRET!);
```

```bash
# .env.local (gitignored)
JWT_SECRET=<paste the output of openssl rand -base64 32>
```

Changing this secret logs everyone out, which is exactly what you want if the old one leaked.

### How to silence

For test files with throwaway secrets, add them to `.vibepatrolignore`. Otherwise `--ignore VP012`.

---

## VP013: Debug mode left on

**Severity** medium · **Category** web

### What it catches

- Django: `DEBUG = True` at the start of a line in a `settings*.py` file or a `settings/` folder. A value read from the environment, or an indented line inside an `if`, is not flagged.
- Flask: `app.run(..., debug=True)`.
- `FLASK_DEBUG=1` (or `true`) in `.env.production`.
- Express: `app.set('env', 'development')`.

### Why it matters

Debug mode is great on your laptop and dangerous on the internet. It shows full error pages with stack traces, file paths and sometimes settings and environment variables. Flask's debugger goes further: it can let a visitor run Python on your server.

### How to fix

Read it from the environment and default to off.

Bad:

```python
# settings.py
DEBUG = True
```

Good:

```python
import os
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
```

Flask:

```python
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
```

### How to silence

If the file is only ever used locally (like `settings_dev.py`), add it to `.vibepatrolignore`.

---

## VP014: Private key or credentials file in the project

**Severity** critical (committed) or high (not ignored) · **Category** secrets

### What it catches

Files that are almost always secret:

- `*.pem` and `*.key` files that contain a private key
- `*.p12` and `*.pfx` certificate bundles
- `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` (SSH private keys)
- `service-account*.json`, `*-firebase-adminsdk-*.json` and `credentials.json` that contain a `"private_key"` field (Google Cloud and Firebase admin keys)

| Situation | Severity |
|---|---|
| git tracks the file (it's committed) | critical |
| git isn't ignoring it, so the next `git add .` will pick it up | high |
| it's gitignored | not reported |

vibepatrol never prints what's inside these files. For `.pem`, `.key` and the JSON files it only checks whether the text `PRIVATE KEY` or `"private_key"` appears.

### Why it matters

These are full-power credentials. A Firebase admin SDK file skips every security rule you've written. An SSH key can get someone into your server. A committed one should be treated as public.

### How to fix

1. If it was ever committed or shared, revoke it and make a new one (see [I leaked a key, what now?](I-LEAKED-A-KEY.md)).
2. Move it out of the project folder, or at least gitignore it.
3. Point your code at it with an env variable, or better, paste its contents into your host's secret settings.

```gitignore
*.pem
*.key
*.p12
*.pfx
service-account*.json
*-firebase-adminsdk-*.json
credentials.json
```

```ts
// read the path from the environment instead of hardcoding it
const credentialsPath = process.env.GOOGLE_APPLICATION_CREDENTIALS;
```

### How to silence

Add the file to `.gitignore` (that's the fix). For a deliberately fake test certificate, add it to `.vibepatrolignore`.

## VP015: Database password hardcoded in a connection string

**Severity** high · **Category** secrets

### What it catches

A database URL with the username and password written into it, in code or config: `postgres://user:password@host/db`, and the same shape for MySQL, MongoDB and similar. Placeholder values and example files are skipped.

### Why it matters

A URL like that hands over full access to your database to anyone who can read the file. If it is on GitHub or in a browser bundle, bots find it quickly and copy or wipe your data. The password also stays in git history after you delete the line.

### How to fix

1. Change the database password in your provider's dashboard.
2. Put the new URL in `.env.local` or your host's environment settings.
3. Read it in server code only.
4. Make sure `.env` files are in `.gitignore` (see [VP003](#vp003-env-file-can-end-up-on-github)).
5. If the old URL was ever pushed, treat it as leaked: [I leaked a key, what now?](I-LEAKED-A-KEY.md)

```ts
// before
const db = new Pool({ connectionString: "postgres://app:hunter2@db.example.com/app" });

// after
const db = new Pool({ connectionString: process.env.DATABASE_URL });
```

### How to silence

Add the file to `.vibepatrolignore`, or skip the rule with `--ignore VP015`.

## VP016: Hardcoded password or secret in a variable

**Severity** high · **Category** secrets

### What it catches

A variable called `password`, `secret`, `api_key` or similar that holds a real-looking value written into the code. Obvious placeholders and values read from the environment are not flagged.

### Why it matters

A password written into code is readable by everyone who can open the file: in the repo, in your build output and in git history. Attackers search public repos for names like `password` and `api_key` because they are so often followed by a real value.

### How to fix

1. Create a new password or secret in whatever it protects, and retire the old one.
2. Put it in `.env.local` and your host's env settings, never in code.
3. Read it in server code, and fail early when it is missing.
4. Keep a `.env.example` with the names and empty values for your teammates.

```ts
// before
const password = "correct-horse-battery-staple";

// after
const password = process.env.DB_PASSWORD;
if (!password) throw new Error("DB_PASSWORD is not set");
```

### How to silence

Add the file to `.vibepatrolignore`, or skip the rule with `--ignore VP016`.

## VP017: Supabase policy that lets everyone in

**Severity** high · **Category** database

### What it catches

A Row Level Security policy in a SQL migration with `USING (true)` or `WITH CHECK (true)`, which checks nothing. Matches in documentation and example files are reported at a lower severity.

### Why it matters

Turning on Row Level Security does not protect a table by itself. A policy with `USING (true)` tells Postgres that every row is allowed for every caller, so the anon key, which is public, can read or change everything. It looks safe in the dashboard because the RLS badge is on.

### How to fix

1. Let each signed-in user reach only their own rows.
2. For data that really is public, make it read-only (`for select using (true)`) and keep writes behind an ownership check.
3. Drop the open policy.
4. Test it: call the API with only the anon key and make sure you cannot see or change other rows.

```sql
-- before
create policy "open" on public.todos for all using (true);

-- after
create policy "own rows" on public.todos
  for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
```

### How to silence

Add the file to `.vibepatrolignore`, or skip the rule with `--ignore VP017`.

## VP018: ORM table without Row Level Security

**Severity** medium · **Category** database

### What it catches

A Drizzle or Prisma table in a Supabase project with no SQL migration that turns on Row Level Security. Tables that have SQL migrations are handled by [VP005](#vp005-supabase-table-without-row-level-security).

### Why it matters

ORMs create tables without Row Level Security, and Supabase exposes every table in the `public` schema through its API. If the table is never given RLS, anyone with your project URL and the public anon key can read or change it directly, even though your app only ever reaches it through the ORM.

### How to fix

Add a SQL migration (Drizzle: `drizzle-kit generate --custom`, Prisma: `prisma migrate dev --create-only`):

```sql
alter table public."Post" enable row level security;
```

With RLS on and no policies, the public API sees nothing, and your ORM keeps working because it connects as a database role that skips RLS. Add policies only for what browsers should do through the Supabase client. Drizzle users can also declare it in code with `.enableRLS()`.

### How to silence

Add the file to `.vibepatrolignore`, or skip the rule with `--ignore VP018`.
