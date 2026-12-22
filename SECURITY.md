# Security

SecureCheck runs inside other people's repositories. This page says what it can touch there, what leaves the runner, and what is left to worry about.

## What it can do in your repository

| Part | Permissions | What for |
| --- | --- | --- |
| Scan | `contents: read`, `vulnerability-alerts: read`, `security-events: write` | Read the code and the alert list, put findings in the Security tab |
| Updates | `contents: write`, `pull-requests: read`, `actions: read` | Merge a checked update and delete its branch, read the pull requests and whether their tests passed |

The permissions are written in your own workflow, so you can see and narrow them. The scan never writes to your code, your pull requests or your issues.

The two parts are separate jobs on purpose. The scan runs code of your repository (ESLint settings, Rust build scripts), so it must not be able to change anything there. The one thing it may write is findings in the Security tab. The updates job can write, so it runs no code but SecureCheck's own.

## Secrets

- `DISCORD_WEBHOOK_URL` is given to the message step only, `ANTHROPIC_API_KEY` to the AI review step only. Neither is written to a file, a log or an output, and an error from Discord never repeats the address.
- Scanners are started without any environment variable whose name looks like a secret.
- The checkout leaves no token behind (`persist-credentials: false`). In a job of your own, set that yourself.
- Gitleaks masks what it finds, so its report says where a key is and not what it is. The other scanners can quote a line of your code as it stands there.

A pull request from a fork gets no secrets from GitHub, so it is scanned without the message. The AI review does not read pull requests at all. It reads what came into the branch the weekly run is on, whoever it came from.

## What leaves the runner

| To | What |
| --- | --- |
| GitHub | Findings for the Security tab, the reports of the run |
| Semgrep | The address of the repository and usage data, to pick the rules. Not your code |
| Trivy's database, npm, PyPI, crates.io, GitHub releases | Requests for downloads |
| npm, crates.io, osv.dev (updates) | Names and versions of the packages an update brings or replaces |
| Anthropic, only with a key | The code that changed, with the files around it, as it is |
| Discord, only with an address | The short list of what needs you |

If your code must not leave GitHub, do not set `ANTHROPIC_API_KEY`. The AI review follows no links and opens no submodules, so nothing from outside the repository is sent. Files made to hold keys (`.env`, `.pem` and the like) are not sent either.

## Public repositories

The logs, pages and downloads of a public repository are public. Holes in packages and AI findings appear there as a number only. The details of an AI finding are in the Security tab, those of a package under Dependabot alerts, and both in the Discord message. A pull request does not show them either, not even with `upload-sarif`. Keys are named with their place, because they are already public and need a hurry. Hints from Semgrep and Trivy's settings checks are listed in full: anyone can run the same free tools on public code.

## What an attacker could try

- **A pull request from a fork that attacks the scan.** It can put code in an ESLint setting or a build script, which then runs in a job that can only read and holds no secret. It can also break a scanner, which shows up as "could not look".
- **Code that talks to the AI.** Text in a file can try to convince the reader that nothing is wrong. It can only hide a finding that way: the answer is a list with fixed fields, and nothing acts on it.
- **A bad release of a package.** The updates wait 7 days, check for reports and refuse npm packages that start to run a script when they are installed. A release that stays unnoticed for longer than that gets through, as it would with a person.
- **A pull request dressed up as Dependabot's.** The author, the signature of GitHub, the branch and the number of commits all have to match, and it has to come from the repository itself.
- **SecureCheck itself.** Whoever controls this repository controls what runs in yours. Pin a commit instead of `@v2` if that matters to you.

## Known limits

- ESLint plugins and Rust build scripts of your project run in the same job as the two secrets, when they are set. They are not handed over, but a malicious package that runs there could still find them. Use an API key made for this alone, with a spending limit.
- Semgrep's rules, Trivy's database and the Linux libraries a Rust project needs are downloaded fresh on every run and are not pinned.
- Text in a public report is cleaned of markup, but the file names and messages of a scanner come from the code it read.
- The AI review reads once a week, after a change went in. Code from before it was switched on has not been read.
- crates.io does not say which crates run code while they are built, so an update that adds such a crate is not held back for it.
- pnpm and Yarn are only used to install the ESLint of a project that uses them. They are pinned by version, not by checksum.

## Reporting a vulnerability

Email `support@wickitlab.com`. Please do not open a public issue. Say what is wrong, how to repeat it and what somebody could do with it. An answer follows within a few working days.

Once a fix is out and users had time to update, the problem is described in the changelog.
