# A key has leaked: what to do

Rotate first, clean up later. Deleting the file, force-pushing or making the repository private does not make a key safe, because it may already have been copied. The only real fix is to make the old key stop working.

## The first ten minutes

1. Tell the user to revoke or rotate the key at the provider and create a new one. You cannot do this for them. Give them the link below.
2. Put the new key in a server-only env variable (`.env.local`, gitignored, or the host's secret settings). Never back in the code, and never in a variable with a public prefix.
3. Redeploy so the app uses the new key.
4. Ask the user to check usage and billing for the last few days. Look for spikes, regions they do not use or models they never call.
5. Suggest a spending limit or alert at the provider.
6. Re-run `npx --yes vibepatrol@0.2.3 .` to confirm the finding is gone.

Do not print the old or new key at any point. Refer to it by provider and file.

## Where to rotate

| Provider | Where |
| --- | --- |
| Anthropic | https://console.anthropic.com/settings/keys |
| OpenAI | https://platform.openai.com/api-keys |
| Stripe | https://dashboard.stripe.com/apikeys (use Roll key) |
| AWS | IAM, Security credentials: deactivate, then delete the access key |
| GitHub | https://github.com/settings/tokens |
| Supabase | Project Settings, API Keys. Rotate the service role (secret) key, or the JWT secret for legacy keys |
| Firebase / Google Cloud | IAM, Service accounts: delete the leaked key and create a new one |

A Firebase web API key (starts `AIza`) is designed to be public. Firebase Security Rules protect the data, see rule VP007.

## Cleaning git history afterwards

Once the key is dead, removing it from history is tidiness, not safety. Back up or make a fresh clone first, tell collaborators they will need to re-clone, and expect to force-push. Use [git filter-repo](https://github.com/newren/git-filter-repo):

- Remove a whole file from every commit: `git filter-repo --invert-paths --path .env`
- Replace a string everywhere: `git filter-repo --replace-text replacements.txt`, where each line is `text-to-find==>REMOVED`. Delete `replacements.txt` afterwards, it contains the key.

Only run these with the user's explicit agreement, because they rewrite history. GitHub may still hold old commits in pull requests and forks, see https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository

## Stop it happening again

- Run vibepatrol before every push, or in CI.
- Keep `.env*` in `.gitignore`.
- Turn on GitHub secret scanning and push protection.
- Set spending limits at every provider that offers them.
