# vibepatrol rules at a glance

Run `npx --yes vibepatrol@0.2.2 explain <RULE_ID>` for the full explanation of any rule. Severities can move up or down depending on what the scan finds (for example a `.env` file that is committed is critical, one that is only missing from `.gitignore` is high).

| ID | Severity | What it catches | Usual fix |
| --- | --- | --- | --- |
| VP001 | critical | Secret key hardcoded in code (Anthropic, OpenAI, Stripe, AWS, GitHub, Slack, private keys, Supabase service role) | Move to a server-only env variable, then rotate the key |
| VP002 | critical | Secret exposed through a public env variable (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`) | Drop the public prefix, use it only in server code, rotate the key |
| VP003 | critical | `.env` file committed or not covered by `.gitignore` | Add `.env*` to `.gitignore`, untrack the file, rotate anything it held |
| VP004 | high | AI SDK called from the browser (`dangerouslyAllowBrowser: true`) | Call the provider from a server route and keep the key there |
| VP005 | high | Supabase table created without Row Level Security | Enable RLS on the table and add policies |
| VP006 | critical | Supabase service role key used in browser code | Use the anon key in the browser, keep the service role on the server, rotate it |
| VP007 | critical | Firebase rules that let anyone read or write | Replace `if true` rules with rules that check `request.auth` |
| VP008 | medium | CORS open to every website | List the exact origins you trust |
| VP009 | high | SQL built by gluing strings together | Use parameterised queries |
| VP010 | medium | Code that runs or renders untrusted input (`eval`, `dangerouslySetInnerHTML`, `innerHTML`, `v-html`) | Render as text, or sanitise with a maintained library |
| VP011 | low | Missing or thin `.gitignore` | Add the usual entries for `.env*`, `node_modules`, build output and key files |
| VP012 | high | Weak or hardcoded auth secret (JWT, sessions, NextAuth) | Generate a long random secret and read it from the environment |
| VP013 | medium | Debug mode left on (Django, Flask, Express) | Turn debug off outside local development |
| VP014 | critical | Private key or credentials file in the project (`.pem`, `id_rsa`, service account JSON) | Remove it from the project, keep it out of git, rotate the key |
| VP015 | high | Database password hardcoded in a connection string | Move the URL to a server-only env variable and rotate the password |
| VP016 | high | Hardcoded password or secret in a variable | Read it from an env variable, rotate the committed value |
| VP017 | high | Supabase policy that lets everyone in (`USING (true)`) | Check `auth.uid()` against the row's owner, or make public data read-only |
| VP018 | medium | Drizzle or Prisma table without a migration that enables RLS | Add a migration with `alter table ... enable row level security` |

Rule ids are stable. They are never renamed or reused. New rules may exist in newer versions: `npx --yes vibepatrol@0.2.2 rules` lists what the pinned version checks.
