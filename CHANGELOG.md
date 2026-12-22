# Changelog

All notable changes to SecureCheck. The format is based on [Keep a Changelog](https://keepachangelog.com/), and versions follow [semantic versioning](https://semver.org/).

## [2.1.2] - 2026-12-22

### Fixed

- `updates.yml` left the branch of an update behind after it went in. GitHub deletes a merged branch only when a person merges, and Dependabot does it only most of the time. Now `updates.yml` does it.

## [2.1.1] - 2026-12-22

### Security

- Semgrep decides with the package `wcmatch` which files a rule is for. The version it asks for has two known holes, where matching a crafted file name can take minutes. The scan now brings a newer one.

## [2.1.0] - 2026-12-22

### Added

- An update that brings a version with a known hole is left to you when the hole is rated high or critical, or not rated at all, unless your project had it before.

### Fixed

- `updates.yml` held back every update that brings an npm package nobody looks after any more, even one deep down. npm marks those like a release its makers took back. Now only such a release holds an update back.
- The question whether a version is reported as malicious took the first part of the answer for all of it.

## [2.0.0] - 2026-12-22

The scan was rebuilt after measuring it on 31 repositories: 304 alarms about keys were all wrong, and several checks had reported zero for months because they crashed.

### Changed

- **A run can go red now.** With the new default `fail-on: auto` it does when something needs you: a key that looks real, a security check that could not look, a serious finding of the AI review, or, on a scheduled run and on one started by hand, a serious hole in a package that has a fix. `fail-on: none` keeps it green.
- **Discord gets a message only when something needs you**, instead of one per run.
- The AI review reads the changed files with what surrounds them instead of the first 40,000 characters of a diff, and checks its own findings in a second pass. It reads once a week what came in, instead of every pull request.
- Holes in packages come from GitHub's Dependabot alerts. Lock files are read with Trivy in a pull request, or when the alerts cannot be read.
- `scan.yml` calls the action, so both give the same result, and it takes the scripts from the version you call instead of from the main branch.
- Scanner findings go to the Security tab only when asked for (`upload-sarif: true`). The findings of the AI review go there by themselves in a public repository.
- On public pages, holes in packages and AI findings appear as a number.
- The default Node.js version is 24, and the SecureCheck scripts need 22 or newer.

### Added

- `updates.yml`: merges the small updates of Dependabot after checking them, and lists the rest with the reason.
- "Could not look", with the reason, for every check that broke or was not allowed to look.
- New or old, for hints about code and settings.
- Rules for keys of Discord and Supabase.
- `report-name`, for a run that scans more than once.
- What Ruff, Clippy, Lizard and jscpd found is in the download as well.
- A whole scan of a repository with known problems in the tests of SecureCheck itself.

### Fixed

- Clippy never ran on a project with system libraries or a Tauri app. The libraries are installed now, and Tauri's missing files no longer stop it.
- `dotnet format` failed on Windows projects and counted that as zero.
- Trivy skipped development packages, and reported zero for projects without a lock file.
- The scan no longer counts its own files.
- Every tool is pinned. The programs, the Python packages and the npm packages have a checksum as well.
- LGPL was counted as a licence that asks for your own code, and a package once per lock file.

### Removed

- The inputs `python-version`, `dotnet-version`, `gitleaks-version` and `run-claude`, and `python_version` and `dotnet_version` of `scan.yml`. Take them out when you move to `@v2`: a reusable workflow does not start with an input it does not know.
- `gate.mjs`. `report.mjs` decides now.

### Moving from v1

1. Change `@v1` to `@v2` and take out the inputs above.
2. Add `vulnerability-alerts: read` to the permissions, and `security-events: write` for a public repository with the AI review.
3. Add a weekly schedule if there is none. The AI review only reads on that run.
4. Run it once by hand. Put what is not a key into `.gitleaks.toml` before you rely on it.

`@v1` keeps working as it did. If you call `@main`, you get this version the day it is merged: change to `@v1` before that, or take the steps above.

## [1.0.1] - 2026-11-11

- `scan.yml` gets its scripts from the new address of this repository.

## [1.0.0] - 2026-07-27

- The first tagged version: the action and the reusable workflow with Gitleaks, Semgrep and Trivy, quality counts, SARIF upload, the `fail-on` setting, one Discord message per run and the optional AI review of a pull request.
