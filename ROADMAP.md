# Roadmap

**Status:** release: path to v1.0.0. **Last reviewed:** 2026-09-24.

SecureCheck is a reusable GitHub Actions security pipeline (gitleaks, Semgrep,
Trivy, optional Claude PR review) that consumer repos call from their own
`security.yml`. All the scanning and gating logic already runs in production
across several private repos. "Done" for v1.0.0 means the remaining
documentation and pinning gates are closed and a tagged, Marketplace-listed
release exists.

> How this file is used: Claude Project threads build the first unticked item
> under **Now**, one item per branch and pull request, and tick it in that
> same PR as `- [x] ... (#PR)`. The maintainer owns the order and the lists; threads
> never add to Now, Next or Later themselves, they propose under **Ideas**.

## Now (path to v1.0.0)
- [x] **Document the input matrix**: every `workflow_call`/action input, its
  default, and what it does, in README. Done when: README has a table
  covering every input in `action.yml`. (#6)
- [x] **Document the secret matrix**: every secret the action expects
  (`DISCORD_WEBHOOK_URL`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN` scopes) and
  whether it is required. Done when: README lists each one with required/optional. (#9, #41)
- [x] **Consumer install template**: add `examples/security.yml` (minimal) and
  `examples/security-with-claude.yml` (Claude variant), linked from README.
  Done when: both files exist under `examples/` and are linked from README. (#6)
- [x] **Version pinning policy**: document in README/CHANGELOG that consumers
  pin `@v1` for stable or `@main` for latest, and the `v1.0.0`/`v1.0.1`/`v1.1.0`
  tag scheme. Done when: the policy is written down and CHANGELOG has an
  Unreleased section following it. (#43)
- [x] **Consumer smoke fixture**: a `tests/consumer-fixture/` with intentional
  leaks/SAST hits/CVEs, run in this repo's own CI. Done when: `ci.yml` runs the
  action against the fixture and the run is green. Built by `test/smoke.mjs`,
  so no key-shaped text is kept in the repository. (#7)
- [ ] **Tag v1.0.0 and list on Marketplace (the maintainer)**: cut the tag, publish a
  GitHub release, and complete the Marketplace listing. Done when: `v1.0.0` is
  tagged, a GitHub release exists, and the Marketplace listing is live.

## Next
- [ ] **Update consumer repos to pin `@v2`**: move private consumers off
  branch/SHA references and `@v1` onto the tag. Done when: at least 5 consumer
  repos reference `@v2`.
- [x] **Severity threshold gating**: add a "fail PR if critical findings" mode
  on top of the existing `fail-on` input. Done when: a new input controls this
  and is documented. It became a new value of the same input, `fail-on: auto`. (#7)

## Later
- Additional scanners (osv-scanner, kubesec for k8s manifests)
- Slack/Teams channel posters alongside Discord
- Markdown PR comment with findings, alongside the Discord embed
- Re-run knob to refresh a stale Trivy DB without bumping the workflow version

## Ideas
- Run ESLint and Clippy as another user of the runner, so that code of the
  scanned project can not reach the secrets of the job
- A monthly job that proposes newer versions of Gitleaks, Trivy and the Python
  scanners, which are moved by hand today
- A first AI review of a whole repository. Today only changes are read
- Python and NuGet updates in `updates.yml`, which lists them for a person today

## Done
- [x] gitleaks, Semgrep `auto`, and Trivy CVE/IaC scanning wired into the
  composite action
- [x] SARIF upload to GitHub code scanning (`upload-sarif` input)
- [x] Configurable severity gate (`fail-on` input)
- [x] Optional Claude Sonnet PR review, gated on `ANTHROPIC_API_KEY`
- [x] Discord severity-coded embed (green/yellow/orange/red) plus PR heartbeat
- [x] Per-scanner JSON artifacts retained 14 days
- [x] Em-dash style check gate
- [x] Third-party actions pinned to commit SHAs (2026-06-13)
