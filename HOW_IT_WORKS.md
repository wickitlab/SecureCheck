# How it works

SecureCheck has two parts you can use on their own: the scan and the updates. This page explains what each one decides and why. To set them up, start with the [README](README.md).

## The scan

A scan takes one to two minutes, longer when it has to build a Rust project. It runs on every push and pull request, and once a week on everything.

### Four answers, not a number

Each check ends in one of four ways:

| Answer | Meaning |
| --- | --- |
| Nothing found | It looked, and there was nothing |
| Found | It looked, and there was something |
| Could not look | It broke or was not allowed to. The reason is next to it |
| Skipped | There is nothing for it here, such as the Rust check in a project without Rust |

The third one is the reason for this design. A scanner that crashes also finds zero problems, and a report that says "0" for it is worse than no report.

### What needs you, and what does not

A message that comes every day is a message nobody reads. So there is a short list of things that turn the run red and send a message:

- **A key that looks real.** On every run, because a leaked key is found by others within minutes. Revoke it first, then clean up: it stays in the history.
- **A security check that could not look.**
- **A high or critical hole in a package, when there is a version that fixes it.** On the weekly run only, and one line per package with the version to go to.
- **A high or critical finding of the AI review.**

The rest is on the page of the run. Hints about code and settings are there because one of them is sometimes right, but in our own repositories 260 of 266 were not, so they do not get to interrupt anybody.

### Keys

Gitleaks reads every commit, so a key that was deleted again is found too. Random-looking text in a test file is listed as a guess. A key with a shape of its own (a Stripe key, a private key) counts everywhere, also in a test.

When it is wrong, add the file or the pattern to `.gitleaks.toml`:

```toml
[extend]
useDefault = true

[allowlist]
paths = [
  # Public key of the map service, meant to be in the page.
  '''web/config\.js''',
]
```

### Packages

GitHub already keeps a list of the holes in your packages, for every package manager and with what you dismissed. The scan reads that list. In a pull request it reads the lock files itself, because GitHub's list is about your main branch.

Without a lock file nobody can say exactly which versions you use, so the report names the places where one is missing.

### The AI review

With an API key, Claude reads the code that changed and looks for what scanners cannot see, such as a page that shows one customer the data of another. It gets whole files with every changed line marked, or the parts around the changes when a file has more than 900 lines. It also gets what was taken out, the files that the changed ones import, and the ones that import them. It follows imports in TypeScript, JavaScript and Rust, and in Python when they look like `from .name`.

- **Once a week.** The weekly run reads what came into the branch during the last 8 days, through a pull request or straight. It does the same when you start it by hand. It does not read on a push or in a pull request: that would leave out what comes in another way, and in a public repository it would show a hole to everybody before it is closed. The price for that is a few days: a hole is found after it went in.
- **Two passes.** The first one looks for problems. The second gets the same code and the list, and has to try to prove each one wrong. Only what survives is reported.
- **A limit.** One run reads up to four times 150,000 tokens, which is a very full week. A normal week costs a few cents, a full one about 2 dollars, and the price is in the log. When there is more than that, the report counts as "could not look" and names the first files that were not read. The whole list is in `summary.json` in the download.
- **What it leaves out:** tests, generated files and lock files, documentation and styles, everything that is not text, and files made to hold keys. A change of more than 20,000 characters in a data file is not read either, and the report says so.
- **In a public repository a finding stays open** in the Security tab until you close it. The next run reads other code, so it cannot tell whether you fixed something.

### Quality counts

Lint, formatting, complex functions, duplicated code and copyleft licences are counted and shown. They never turn a run red. If you want lint to block a merge, run it in your own tests, where the settings are yours.

## The updates

Dependabot opens the pull requests. Once a week SecureCheck goes through them and merges the ones that are safe.

An update is merged when every line of this is true:

1. It comes from Dependabot, it is one commit, and GitHub signed it. Nobody added anything.
2. Every package in it moves by a patch or a minor. Below 1.0.0 a minor counts as big, because that is how those projects use it.
3. It only changes npm or Cargo files, including a lock file.
4. Your tests passed on exactly this commit, in the last 14 days, and none of them was skipped. When you name the jobs that count, this is about those.
5. Every version it brings, also the ones deep down, comes from the usual registry, is at least 7 days old, was not withdrawn, is not reported as malicious and has no known hole that is rated high or critical, or not rated at all. For npm two more things count: no package starts to run a script when it is installed, and its makers did not take that version back. A hole or a script your project already lived with is no reason to stop, and neither is a package that nobody looks after any more.
6. It still fits on the main branch.

After the merge its branch is deleted.

Most malicious releases are found within days, which is what the 7 days are for. Two updates that change the same lock file were never tested together, so only one of them goes in per run. Security updates go first.

Everything else is listed on the page of the run with the reason, next to the packages that have a newer major version. An update that only has to wait says from which day it can go in.

It runs from your main branch, so a pull request cannot change the rules, and it never runs your code or the code of a package.

### What it needs from your tests

- They have to run for Dependabot's pull requests. Look for a condition like `github.actor != 'dependabot[bot]'`.
- They have to say something. If your workflow only builds, an update that breaks the program at run time gets through.

A merge made this way does not start workflows that run on a push, so it does not release or deploy anything by itself.

## When something does not work

| What you see | What to do |
| --- | --- |
| Packages: could not look | Give the workflow `vulnerability-alerts: read`, and switch Dependabot alerts on |
| Keys: only part of the history is checked out | You use the action in a job of your own. Give `actions/checkout` `fetch-depth: 0` |
| Clippy: it does not build on Linux | The project needs Windows, or a library the runner does not have. The rest of the scan is not affected |
| No Discord message | Nothing needed you. If something did, the log of the step says why it was not sent |
| The AI review could not look | The reason is in the report. Most often the key is wrong, or its account has no credit left or reached its spending limit |
| The AI review never reads | It reads on a scheduled run, or when you start one by hand. Give your workflow a weekly `schedule` |
| An update says its tests never ran | They skip Dependabot's pull requests, see above |
| The updates stop with "There is no workflow file" | Your tests are in a file with another name than `ci.yml`. Give it with the input `tests` |
| An update says a lock file is written in a form that is not known here | npm 7 and newer, pnpm 9 and newer and Cargo are read. A file from an older version, or from a newer one than SecureCheck knows, is left to you |
| Nothing ran this week | GitHub stops the schedule of a public repository after 60 days without a commit. Press "Enable workflow" on its Actions page |
