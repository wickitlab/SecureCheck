<p align="center">
  <img src="assets/banner.png" alt="SecureCheck banner" />
</p>

**One security check for every repository you ship, quiet until something needs you.**

SecureCheck looks through a repository for leaked keys, holes in packages and risky code, on every change and once a week. It raises the alarm for a key that looks real, a serious hole that has a fix, or a check that could not look. Everything else it finds is in the report of the run, for when you want to read it. An optional AI review goes through the new code once a week and looks for the mistakes scanners do not see.

It also takes care of dependency updates: small ones that Dependabot proposes are checked and merged, and you get a short list of the ones that need a person.

All of it lives in this one repository. Each repository that uses it holds a few lines that call it, so an improvement here reaches every project at once.

## Contents

- [Tech stack](#tech-stack)
- [Prerequisites](#prerequisites)
- [Getting started](#getting-started)
- [Features (built)](#features-built)
- [Inputs and secrets](#inputs-and-secrets)
- [Usage](#usage)
- [Project structure](#project-structure)
- [Tests](#tests)
- [Security](#security)
- [What's not yet built](#whats-not-yet-built)
- [License](#license)

## Tech stack

| Layer | Technology |
| --- | --- |
| Delivery | Composite action (`action.yml`) and two reusable workflows (`scan.yml`, `updates.yml`) |
| Keys | Gitleaks, with extra rules for Discord webhooks and Supabase keys |
| Packages | GitHub's Dependabot alerts, and Trivy for lock files in a pull request |
| Code and settings | Semgrep with its `auto` rules, Trivy for containers and infrastructure files |
| AI review | Claude Sonnet, through `@anthropic-ai/sdk` |
| Quality counts | ESLint, Ruff, Clippy and rustfmt, `dotnet format`, Lizard, jscpd |
| Glue and tests | Node.js scripts without other dependencies, `node --test` |

## Prerequisites

- A GitHub repository with Actions enabled. Public and private both work, on the free plan too.
- Dependabot alerts switched on (Settings, Advanced Security). They know every package manager and which version fixes a hole.
- Optional: a Discord webhook, for a message when something needs you.
- Optional: an Anthropic API key, for the AI review.

## Getting started

1. Create `.github/workflows/security.yml` in the repository you want to scan:

   ```yaml
   name: Security

   on:
     push:
       branches: [main]
     pull_request:
     schedule:
       - cron: '0 6 * * 1'     # every Monday
     workflow_dispatch:

   permissions:
     contents: read
     vulnerability-alerts: read   # GitHub's list of holes in your packages
     security-events: write       # AI findings in the Security tab, not needed when private

   jobs:
     scan:
       uses: wickitlab/SecureCheck/.github/workflows/scan.yml@v2
       secrets:                   # both are optional
         DISCORD_WEBHOOK_URL: ${{ secrets.DISCORD_WEBHOOK_URL }}
         ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
   ```

   Keep the weekly run: a hole is often found in a package long after you installed it, and it is the run on which the AI review reads. GitHub switches the schedule of a public repository off after 60 days without a commit, and says so by email.

2. Optionally set the two secrets. Paste the values when asked, never into a file:

   ```bash
   gh secret set DISCORD_WEBHOOK_URL --repo <owner>/<repo>
   gh secret set ANTHROPIC_API_KEY --repo <owner>/<repo>
   ```

3. Run it once by hand (Actions, Security, Run workflow) and look at the result. If it names keys that are not keys, [accept them](#accepting-a-finding) before you rely on it.

4. Optionally let it handle updates as well: copy [`examples/updates.yml`](examples/updates.yml) and [`examples/dependabot.yml`](examples/dependabot.yml).

The other templates are in [`examples/`](examples/), including the scan as a step in a job of your own.

### Versioning

Releases are tagged `vX.Y.Z`: a patch for fixes, a minor for something new that keeps existing callers working, a major for anything that can change the result of your runs. The tag `v2` moves to the newest `v2.x.y`. Pin an exact tag or a commit if nothing should change under you: the workflows always use the scripts of the version you call.

## Features (built)

### The scan

| Check | What it looks at | Raises the alarm |
| --- | --- | --- |
| Keys | Every commit, also what was deleted later | For a key that looks real, on every run. A guess in a test or an example is only listed |
| Packages | Known holes in what you depend on | On the weekly run, for a high or critical hole that has a fix |
| Code | Patterns that are often a mistake | Never. Most of these are false alarms, so they are hints in the report |
| Settings | Workflows, containers, infrastructure files | Never, listed as hints |
| AI review | On the weekly run: the code that came in, with the files around it | For a high or critical finding |
| Quality counts | Lint, formatting, complex functions, duplicated code, copyleft licences | Never, they are counts |

- **It says when it could not look.** A scanner that crashed or a list it was not allowed to read shows up as "could not look" with the reason, never as zero. For keys, packages, code, settings and the AI review that raises the alarm too. Packages without a lock file are named, because nobody can say exactly which versions those are.
- **New or old.** Code and settings hints say whether the line changed in this pull request, this push or this week.
- **The AI review reads once a week** what came in during the last 8 days, with or without a pull request. A second pass tries to prove every finding wrong and drops what does not hold. Each run has a limit and prints what it cost, a few cents in a normal week.
- **Public repositories stay discreet.** Holes in packages and AI findings appear as a number on the public pages. The details are in the Security tab, which only people with write access can open, and in the Discord message. For packages that takes Dependabot alerts.

### The updates

- **Merged when all of this is true**: it comes from Dependabot and nobody added to it, every step is a patch or a minor, every version it brings is at least 7 days old and comes from the usual registry, none is withdrawn, reported as malicious or brings a serious hole you did not have, no npm package starts to run a script when it is installed, and your own tests passed on exactly that commit.
- **Listed for you when not**, with the reason. So are packages with a newer major version, which Dependabot is told not to propose.
- npm and Cargo are checked today. Updates of anything else are listed for you.

## Inputs and secrets

### `scan.yml` and the action

| `scan.yml` | Action | Default | Meaning |
| --- | --- | --- | --- |
| `fail_on` | `fail-on` | `auto` | When the run goes red. `auto`: whenever something needs you. `none`: never. `low`, `medium`, `high`, `critical`: any security finding that serious |
| `upload_sarif` | `upload-sarif` | `false` | Also list every scanner finding in the Security tab. Needs `security-events: write` |
| `style_check` | `style-check` | `false` | Also fail when a change adds an em dash |
| `node_version` | `node-version` | `24` | Node.js version for the ESLint of your project |
| | `report-name` | `securecheck-reports` | Name of the download with the full reports |

| `scan.yml` secret | Action input | Required | Used for |
| --- | --- | --- | --- |
| `DISCORD_WEBHOOK_URL` | `discord-webhook` | no | A message when something needs you |
| `ANTHROPIC_API_KEY` | `anthropic-api-key` | no | The weekly AI review, paid for by that account |

| Permission | Needed | Without it |
| --- | --- | --- |
| `contents: read` | always | The run cannot read the code |
| `vulnerability-alerts: read` | recommended | Lock files are read with Trivy instead, and packages without a lock file are "could not look" |
| `security-events: write` | public repository with the AI review, or `upload_sarif` | AI findings only reach Discord |

### `updates.yml`

| Input | Default | Meaning |
| --- | --- | --- |
| `tests` | `ci.yml` | File name of the workflow that tests your pull requests |
| `jobs` | empty | Jobs of it that must have passed, separated by commas. `test` also stands for `test (22)` and `test (24)`. Empty: all of them, and none skipped |
| `trial` | `false` | Only say what would be merged |

It needs `contents: write`, `pull-requests: read` and `actions: read`.

## Usage

- **A quiet run** is green, sends nothing and says "nothing needs you" on its page.
- **A run that needs you** is red, marks the line where it can, and sends one Discord message with what to do. With `fail-on: none` it stays green and still sends the message.
- **The report** is on the page of the run. The download next to it has every finding of every scanner, for 14 days. In a public repository the holes in packages are left out of it.

### Accepting a finding

A finding you looked at and accept is written down where that scanner looks for it, so the reason stays in your repository:

| Finding | Where |
| --- | --- |
| Something that is not a key | `.gitleaks.toml`, with `[extend] useDefault = true` and an `[allowlist]` of paths or patterns |
| A hole that does not affect you | Dismiss the alert on GitHub, with the reason |
| A code or settings hint | A `nosemgrep` comment on the line, or `.semgrepignore` |
| A container or infrastructure hint | `.trivyignore` |

## Project structure

```
SecureCheck/
  action.yml                The scan, as an action
  .github/workflows/
    scan.yml                The scan, as a whole job: checks out and calls action.yml
    updates.yml             Goes through the Dependabot updates
    ci.yml                  Tests, and a whole scan of a repository with known problems
    security.yml            SecureCheck scanning itself
    own-updates.yml         SecureCheck's own updates
  scripts/
    scan.mjs                Runs every check. parse.mjs, run.mjs, tools.mjs and changes.mjs belong to it
    reader.mjs, pack.mjs    The AI review, and choosing what it reads
    report.mjs              Decides what needs you, writes the page
    discord.mjs             The message
    updates.mjs, locks.mjs  Decides about each update, reads lock files and registries
    versions.mjs, web.mjs   Comparing versions, asking servers
    *.test.mjs              Tests, next to what they test
  test/smoke.mjs            The repository with known problems
  tools/requirements.txt    The Python scanners, pinned with checksums
  examples/                 Workflows to copy
  ARCHITECTURE.md  HOW_IT_WORKS.md  SECURITY.md  ROADMAP.md  CHANGELOG.md
  LICENSE  COMMERCIAL.md
```

`embed.mjs`, `notify.mjs` and `claude-review.mjs` are only there for callers that still use `@v1`.

## Tests

```bash
npm ci --ignore-scripts
npm test    # node --test over scripts/**/*.test.mjs
```

The unit tests give each part made-up scanner output and a stand-in for GitHub and the Anthropic API. CI also runs the real scanners on a repository in which every key, hole and lint is known, and compares the result with what is in it.

## Security

SecureCheck runs inside other repositories, so what it can touch is written down in [SECURITY.md](SECURITY.md). In short:

- The scan cannot change your code, your pull requests or your issues. The one thing it may write is findings in the Security tab.
- Only the updates workflow can change your repository, and it runs none of your code.
- Each secret is given to the one step that needs it. Scanners run without any.
- Actions are pinned by commit, the scanners and SecureCheck's own packages by checksum. What is not pinned is listed under [known limits](SECURITY.md#known-limits).
- With the AI review on, the code that came in and the files around it are sent to Anthropic.

Report vulnerabilities by email to support@wickitlab.com, not through a public issue.

## What's not yet built

- Updates for more package managers than npm and Cargo.
- A GitHub Marketplace listing.
- A first AI review of a whole repository. Today it reads what changes.
- Newer versions of the scanners themselves are put in by hand.

## License

This project is dual-licensed:

- [AGPL v3](LICENSE) - free for open-source use. Derivatives and SaaS deployments must release their source under AGPL.
- [Commercial license](COMMERCIAL.md) - for proprietary or closed-source use, or hosted services that do not want to comply with AGPL source-disclosure requirements. Contact support@wickitlab.com for terms.
