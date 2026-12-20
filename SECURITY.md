# Security policy

vibepatrol is a security tool, so a bug in it can hurt more than most. Thank you for taking the time to report one properly.

## Reporting a vulnerability

**Please don't open a public issue.** Report it privately through GitHub:

1. Go to the [Security tab](https://github.com/abdullahafaq/vibepatrol/security) of this repo.
2. Click **Report a vulnerability**.
3. Describe the problem, how to reproduce it and what impact you think it has.

Or open the form directly: [report a vulnerability](https://github.com/abdullahafaq/vibepatrol/security/advisories/new).

I'll acknowledge your report within a few days, keep you updated while I work on a fix, and credit you in the release notes if you'd like.

## What counts

Things I want to hear about privately:

- vibepatrol printing, logging or writing a full secret anywhere (it should always be masked).
- vibepatrol making any network request.
- A crafted file or folder in a scanned project that makes vibepatrol run code, run a shell command, or read or write outside the project.
- A crafted input that makes the GitHub Action run unintended commands.
- Anything in the published npm package that shouldn't be there.

Things that are better as a normal [issue](https://github.com/abdullahafaq/vibepatrol/issues/new/choose):

- A rule flagging something safe (a false positive).
- A rule missing something it should catch (a false negative), unless the details would help someone attack real apps.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes |
| 0.1.x | No, please upgrade |

Only the latest release gets fixes. The GitHub Action pins the exact npm release that matches its tag, so it never runs unreviewed code.

## Leaked a key yourself?

That's not a vibepatrol vulnerability, but it is urgent. Go to [I leaked a key, what now?](docs/I-LEAKED-A-KEY.md) and rotate it first.
