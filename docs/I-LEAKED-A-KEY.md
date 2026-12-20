# I leaked a key, what now?

Breathe. This happens to a lot of people, including experienced engineers. What matters is what you do in the next ten minutes.

> [!IMPORTANT]
> **Rotate first, clean up later.** Deleting the file, force-pushing or making the repo private does **not** make the key safe. Bots scan public GitHub commits within minutes, and anything that was ever in your browser bundle may already be cached or copied. The only real fix is to make the old key stop working.

## The next 10 minutes

1. **Revoke or rotate the key** at the provider (links below). Create a new one, then delete or disable the old one.
2. **Put the new key somewhere safe:** an env variable in `.env.local` (gitignored) or your host's secret settings. Never back in the code.
3. **Redeploy** so your app uses the new key.
4. **Check usage and billing** for the last few days. Look for spikes, regions you don't use or models you never call.
5. **Set a spending limit or alert** if the provider supports one, so a future leak hurts less.

Then, when the fire is out, [clean up your git history](#cleaning-git-history) and run `npx vibepatrol` again.

## Where to rotate

| Provider | Where to go | Notes |
|---|---|---|
| Anthropic | [Console → API keys](https://console.anthropic.com/settings/keys) | Create a new key, update your env, then delete the old one. Check usage under the console's usage and billing pages. |
| OpenAI | [Platform → API keys](https://platform.openai.com/api-keys) | Revoke the leaked key. Check the usage page and set a monthly budget under your organisation's limits. |
| Stripe | [Dashboard → API keys](https://dashboard.stripe.com/apikeys) | Use "Roll key" on the secret key. Stripe lets you keep the old one alive for a short window so you can redeploy. [Docs](https://docs.stripe.com/keys) |
| AWS | [IAM → Security credentials](https://console.aws.amazon.com/iam/home#/security_credentials) | Deactivate, then delete the access key. Check billing and CloudTrail for activity you don't recognise. AWS may also email you if it spots the key in public. A temporary key (starts `ASIA`) expires by itself, but deactivate the long-lived key or role that issued it if that leaked too. [Docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) |
| GitHub | [Settings → Developer settings → Tokens](https://github.com/settings/tokens) | Delete the token. Fine-grained tokens are listed on their own tab on that page. Check your security log for anything odd. |
| Supabase | Dashboard → your project → Project Settings → API Keys / JWT Keys | If the service role (secret) key leaked, rotate it there. With the newer API keys you can create a new secret key and delete the old one; with legacy keys, rotating the JWT secret replaces both the anon and service role keys and signs everyone out. [Docs](https://supabase.com/docs/guides/api/api-keys) |
| Slack | [Your Apps](https://api.slack.com/apps) | Open the app, then OAuth & Permissions, and revoke or reinstall to get a new token. For a signing secret, regenerate it under Basic Information. Check the app's recent activity for anything odd. |
| Resend | [Dashboard → API Keys](https://resend.com/api-keys) | Create a new key, update your env, then delete the leaked one. Check your sent emails for messages you didn't send. |
| SendGrid | [Settings → API Keys](https://app.sendgrid.com/settings/api_keys) | Delete the leaked key and create a new one with only the permissions you need. Check your email activity for messages you didn't send. |
| npm | [Revoking access tokens](https://docs.npmjs.com/revoking-access-tokens) | From the npm website open your avatar, then Access Tokens, and delete the token. Then check your packages for versions you didn't publish. |
| Hugging Face | [Settings → Access Tokens](https://huggingface.co/settings/tokens) | Delete or refresh the token. Check your models, datasets and Spaces for changes you didn't make. |
| xAI (Grok) | [xAI Console](https://console.x.ai) | Open API Keys, delete the leaked key and create a new one. Check your usage and billing. |
| Groq | [GroqCloud → API Keys](https://console.groq.com/keys) | Delete the leaked key and create a new one. Check your usage. |
| Perplexity | [Perplexity API console](https://console.perplexity.ai/) | Open the API keys page, revoke the leaked key and generate a new one. Check your usage and billing. |
| Replicate | [Account → API tokens](https://replicate.com/account/api-tokens) | Delete the leaked token and create a new one. Check your predictions and billing for runs you didn't start. |
| Firebase / Google Cloud | [Google Cloud → IAM → Service accounts](https://console.cloud.google.com/iam-admin/serviceaccounts) | For a leaked admin SDK or service account JSON, open the service account, go to Keys, delete the leaked key and create a new one. |

> [!NOTE]
> A Firebase **web** API key (the one starting `AIza` in your Firebase config) is not a secret. It's designed to be public. What protects your data is your Security Rules, see [VP007](RULES.md#vp007-firebase-rules-let-anyone-read-or-write). It's still worth [restricting the key](https://cloud.google.com/docs/authentication/api-keys#adding-api-restrictions) to your domains.

Not on the list? Search for "&lt;provider&gt; rotate API key". Every serious provider has a way to do it.

## Cleaning git history

Once the key is dead, removing it from history is about tidiness and not tripping alarms later, not safety. Do it, but don't panic about it.

The tool for this is [git filter-repo](https://github.com/newren/git-filter-repo). It rewrites history, so:

- make a backup or a fresh clone first,
- tell anyone else working on the repo, because they'll need to re-clone,
- expect to force-push.

**Remove a whole file from every commit** (for example a committed `.env`):

```bash
git filter-repo --invert-paths --path .env
```

**Replace a leaked string everywhere** without deleting the file. Create a file called `replacements.txt` with one line per secret (the text before `==>` is what to find, after is what to put instead):

```text
PASTE-THE-LEAKED-KEY-HERE==>REMOVED
```

Then run:

```bash
git filter-repo --replace-text replacements.txt
```

Delete `replacements.txt` afterwards. It contains the key.

**Push the rewritten history:**

```bash
git remote add origin <your-repo-url>   # filter-repo removes the remote as a safety step
git push --force --all
git push --force --tags
```

GitHub can still hold old commits in pull requests and forks. Their guide covers the extra steps, including asking GitHub Support to purge cached views: [Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

## Why rotating matters more than purging

Think of it like a house key. If you dropped your key in the street, carefully wiping the pavement afterwards doesn't help. You change the lock.

- Copies already exist. Scrapers, forks, CI logs, browser caches and the Wayback Machine don't care that you rewrote history.
- Rotation is instant and complete. Once the old key is revoked, every copy of it is useless.
- Purging is slow and partial. It's worth doing so the key doesn't keep showing up in scanners, but it's step two.

## Stop it happening again

- Run `npx vibepatrol` before you push, or add it to CI with the [GitHub Action](CI.md).
- Keep secrets in env variables, without a public prefix like `NEXT_PUBLIC_` or `VITE_`. See [VP002](RULES.md#vp002-secret-exposed-through-a-public-env-variable).
- Make sure `.env*` is in `.gitignore`. See [VP003](RULES.md#vp003-env-file-can-end-up-on-github).
- Turn on [GitHub secret scanning and push protection](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning) for your repos. It blocks many known key formats at push time.
- Set spending limits at every provider that offers them.
