# Security

SecureCheck runs inside other people's repositories. This page says what it can touch there, what leaves the runner, and what is left to worry about.

## What it can do in your repository

| Part | Permissions | What for |
| --- | --- | --- |
| Scan | `contents: read`, `vulnerability-alerts: read`, `security-events: write` | Read the code and the alert list, put findings in the Security tab |
| Updates | `contents: write`, `pull-requests: read`, `actions: read` | Merge a checked update, read the pull requests and whether their tests passed |

The permissions are written in your own workflow, so you can see and narrow them. The scan never writes to your code, your pull requests or your issues.

The two parts are separate jobs on purpose. The scan runs code of your repository (ESLint settings, Rust build scripts), so it must not be able to write. The updates job can write, so it runs no code but SecureCheck's own.

## Secrets

- `DISCORD_WEBHOOK_URL` is given to the message step only, `ANTHROPIC_API_KEY` to the AI review step only. Neither is written to a file, a log or an output, and an error from Discord never repeats the address.
- Scanners are started without any environment variable whose name looks like a secret.
- The checkout leaves no token behind (`persist-credentials: false`). In a job of your own, set that yourself.
- Gitleaks masks what it finds, so the reports do not hold the key. They do say where it is.

A pull request from a fork gets no secrets from GitHub, so it is scanned without the message and without the AI review.

## What leaves the runner

| To | What |
| --- | --- |
| GitHub | Findings for the Security tab, the reports of the run |
| Semgrep | The address of the repository and usage data, to pick the rules. Not your code |
| Trivy's database, npm, PyPI, crates.io | Requests for downloads |
| npm, crates.io, osv.dev (updates) | Names and versions of the packages an update brings |
| Anthropic, only with a key | The code that changed, with the files around it, as it is |
| Discord, only with an address | The short list of what needs you |

If your code must not leave GitHub, do not set `ANTHROPIC_API_KEY`.

## Public repositories

The logs, pages and downloads of a public repository are public. Holes in packages and AI findings appear there as a number only, and the details go to the Security tab and Discord. Keys are named with their place, because they are already public and need a hurry. Hints from Semgrep and Trivy's settings checks are listed in full: anyone can run the same free tools on public code.

## What an attacker could try

- **A pull request from a fork that attacks the scan.** It can put code in an ESLint setting or a build script, which then runs in a job that can only read and holds no secret. It can also break a scanner, which shows up as "could not look".
- **A pull request that talks to the AI.** Text in code can try to convince the reader that nothing is wrong. It can only hide a finding that way: the answer is a list with fixed fields, and nothing acts on it.
- **A bad release of a package.** The updates wait 7 days, check for reports and refuse new install scripts. A release that stays unnoticed for longer than that gets through, as it would with a person.
- **A pull request dressed up as Dependabot's.** The author, the signature of GitHub, the branch and the number of commits all have to match, and it has to come from the repository itself.
- **SecureCheck itself.** Whoever controls this repository controls what runs in yours. Pin a commit instead of `@v2` if that matters to you.

## Known limits

- ESLint plugins and Rust build scripts of your project run in the same job as the two secrets, when they are set. They are not handed over, but a malicious package that runs there could still find them. Use an API key made for this alone, with a spending limit.
- Semgrep's rules and Trivy's database are downloaded fresh on every run and are not pinned.
- Text in a public report is cleaned of markup, but the file names and messages of a scanner come from the code it read.
- The AI review reads what changed. Code from before it was switched on has not been read.

## Reporting a vulnerability

Email `support@wickitlab.com`. Please do not open a public issue. Say what is wrong, how to repeat it and what somebody could do with it. An answer follows within a few working days.

Once a fix is out and users had time to update, the problem is described in the changelog.
