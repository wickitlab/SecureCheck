# Architecture

For whoever changes SecureCheck. What it does for a user is in [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

There is no server and no stored state. Every run starts on a fresh GitHub runner, installs its tools, looks, reports and is gone.

## The scan

```
caller's security.yml
  -> scan.yml          checks out the caller, and SecureCheck at the version that was called
     -> action.yml     the steps, each with only the secret it needs
        1. scan.mjs      runs every check             -> work/results.json, reports/*
        2. reader.mjs    the AI review, with a key    -> adds one check to work/results.json
        3. report.mjs    decides what needs somebody  -> page, reports/summary.json, SARIF, outputs
        4. discord.mjs   one message, or none
        5. the last step turns the run red
```

`scan.yml` holds no logic. Somebody who uses `action.yml` in a job of their own gets the same scan.

No step stops the run. A step that dies leaves its check out of `results.json`, and `report.mjs` turns every missing one into "could not look", so a crash can never read as clean.

### results.json

```
{ version, repo, isPublic, sha, event, full, range: { base, label } or { error }, at,
  checks: [{ id, name, kind, state, count, findings, why, note, seconds }] }
```

`kind` is `security` or `quality`, `state` is `clean`, `found`, `blind` or `skipped`. A finding has `check`, `severity`, `rule`, `text`, `file`, `line`, and for a package also `name`, `version`, `fix`, `url` and, when it comes from GitHub's list, `alert`. The AI review adds `unread`, the files it did not read or not in full. Everything after the scan reads this file and nothing else.

`isPublic` is null when nobody could say, and `report.mjs` treats that as public. `full` is true for a scheduled run and one started by hand. `range` is what counts as new in this run: `scan.mjs` works it out once, for the hints that are marked as new, the style check and the AI review.

### Choices

- **Two lanes.** Semgrep and Clippy keep every core busy, so they take turns while the light checks run beside them. Tools install in the background, and each check waits only for its own.
- **Scanners run without secrets.** ESLint settings and Rust build scripts are code of the repository. `run.mjs` drops every environment variable whose name looks like a secret before it starts one.
- **GitHub's alerts first, Trivy second.** The alert list covers more package managers and knows what was dismissed. Trivy reads the lock files in a pull request, and stands in when the list cannot be read. A lock file counts only when Trivy lists it as read, not because it is there.
- **Rust is built with what the lock file asks for.** The system libraries are chosen from the crates in `Cargo.lock`. A Tauri app is compiled without its web page, helper programs and extra files, because it refuses to compile while they are missing and a lint needs none of them.
- **The AI review sends the same start twice.** The second pass reuses the code from the cache, which costs a twentieth of reading it again. Both passes use one output format, because another format would empty the cache.
- **A week goes by when a commit came in**, not by the date written in it. A commit can lie on a laptop for two weeks before it is pushed. GitHub keeps a list of the pushes to a branch, and the dates in the commits are only used when that list says nothing.
- **The AI review has a list of what to leave out, not of languages to read.** A language nobody thought of would otherwise be passed over without a word. It also decides for itself what is text: one line in `.gitattributes` makes git treat any file as binary and show nothing of it.
- **AI findings are uploaded per run.** Every run reads other changes, so an upload in the same category would close what an earlier run found.
- **`scan.yml` has no permissions block.** A called workflow can only narrow what the caller gives, and asking for more stops the run before it starts.

## The updates

```
caller's updates.yml, on a schedule, from the main branch
  -> updates.yml       checks out SecureCheck, not the caller
     -> updates.mjs    judges every open Dependabot pull request, merges, lists
          locks.mjs    what a lock file pins, and what npm, crates.io and osv.dev say about it
          versions.mjs how big a step is
```

- **Everything is read through the API.** No code from the repository or from a pull request is on the runner.
- **The size of a step comes from the text GitHub signed**, not from the title or the description, which can be edited.
- **What comes in is the difference between two lock files**, the one the update started from and the one it has now. That shows the packages deep down too, and the same version from another address. A file in a form that is not known counts as unread, not as empty.
- **The merge names the commit that was checked.** If the branch moved in the meantime, GitHub refuses.
- **The branch is deleted by us.** GitHub does it after a person merged but not after a job did, and Dependabot only does it most of the time. When something was pushed to it since the merge, it stays.
- A pull request that could not be checked is left alone and turns the run red.

## Versions

| What | Where | How it is pinned |
| --- | --- | --- |
| Gitleaks, Trivy | `scripts/tools.mjs` | Version and SHA-256 of the release file |
| Semgrep, Ruff, Lizard | `tools/requirements.in` and `.txt` | Every package with its hashes |
| jscpd, Anthropic SDK | `package.json` and `package-lock.json` | Exact versions with integrity |
| Actions | `action.yml` and the workflows | Commit SHA, with the version as a comment |

Dependabot moves the last two. The first two are moved by hand. For the Python tools, change `requirements.in` and run this in `tools/`, with a date a week ago:

```bash
uv pip compile requirements.in --override overrides.txt -o requirements.txt --generate-hashes --only-binary :all: \
  --python-version 3.13 --python-platform x86_64-manylinux_2_34 --exclude-newer <date>
```

`overrides.txt` holds a version that is newer than the one a scanner asks for, for when that one has a known hole.

The scan's rules and lists are not pinned: Semgrep's rules, Trivy's database and GitHub's alerts are always today's.

## Still here for v1

`scan.yml@v1` takes its scripts from the main branch. `embed.mjs`, `notify.mjs` and `claude-review.mjs`, with their tests, stay until nobody calls `@v1` any more.
