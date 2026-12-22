import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import * as scan from './scan.mjs';
import { github } from './web.mjs';

const CLEAN = {
  gitleaks: { report: [], stderr: '12 commits scanned.' },
  semgrep: { report: { results: [], errors: [], paths: { scanned: ['a.js'] } } },
  trivy: { report: { SchemaVersion: 2, Results: [] } },
  lizard: { stdout: '' },
  jscpd: { report: { statistics: { total: { clones: 0, duplicatedLines: 0 } } }, file: 'jscpd-report.json' },
};

/** A context whose scanners answer from `answers` instead of running. */
function context(t, { files = { 'a.js': 'let a;\n' }, answers = {}, tools = {}, shallow = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'scan-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const at = (name) => join(dir, name);
  for (const name of ['repo', 'reports', 'work']) mkdirSync(at(name));
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(at('repo'), file)), { recursive: true });
    writeFileSync(join(at('repo'), file), text);
  }
  const all = { ...CLEAN, ...answers };
  const calls = [];
  return {
    root: at('repo'), reports: at('reports'), work: at('work'), files: Object.keys(files), calls,
    repo: 'o/r', owner: 'o', event: 'push', settings: [], log() {},
    git: (...args) => (args[0] === 'rev-parse' ? String(shallow) : ''),
    tools: Object.fromEntries(Object.keys(CLEAN).map((name) => [name, Promise.resolve(tools[name] ?? { path: name })])),
    run: async (cmd, args) => {
      calls.push([cmd, ...args]);
      const answer = [all[cmd]].flat()[Math.min(calls.filter((c) => c[0] === cmd).length - 1, [all[cmd]].flat().length - 1)];
      if (!answer) return { code: null, stdout: '', stderr: '', failed: `${cmd} is not installed here` };
      const out = args[args.findIndex((a) => ['--output', '--report-path'].includes(a)) + 1];
      if (answer.report && out) {
        const path = answer.file ? join(out, answer.file) : out;
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(path, JSON.stringify(answer.report));
      }
      return { code: 0, stdout: '', stderr: '', failed: '', ...answer };
    },
  };
}

const states = (results) => Object.fromEntries(results.map((r) => [r.id, r.state]));
const find = (results, id) => results.find((r) => r.id === id);

test('a clean repository: every check says so, or says why there was nothing to do', async (t) => {
  const results = await scan.runAll(context(t));
  assert.deepEqual(states(results), {
    keys: 'clean', packages: 'clean', code: 'clean', settings: 'clean', eslint: 'skipped', ruff: 'skipped',
    rust: 'skipped', csharp: 'skipped', complexity: 'clean', duplicates: 'clean', licences: 'clean',
  });
  assert.equal(find(results, 'keys').note, '12 commits');
});

test('a scanner that fails is blind, not clean, and the others carry on', async (t) => {
  const results = await scan.runAll(context(t, {
    tools: { gitleaks: { error: 'the download answered 503' } },
    answers: { semgrep: { code: 2, stderr: 'noise\nInvalid rule schema\n', report: null }, lizard: { failed: 'it was still running after 5 minutes' } },
  }));
  const s = states(results);
  assert.deepEqual([s.keys, s.code, s.complexity, s.packages, s.duplicates], ['blind', 'blind', 'blind', 'clean', 'clean']);
  assert.match(find(results, 'keys').why, /could not be installed: the download answered 503/);
  assert.equal(find(results, 'code').why, 'Invalid rule schema');
});

test('a scanner that ends well but leaves no report is blind', async (t) => {
  const results = await scan.runAll(context(t, { answers: { gitleaks: { stderr: '' }, jscpd: {} } }));
  assert.equal(find(results, 'keys').why, 'it wrote no report');
  assert.equal(find(results, 'duplicates').state, 'blind');
});

test('keys: half a history is not a look at the history', async (t) => {
  const results = await scan.runAll(context(t, { shallow: true }));
  assert.match(find(results, 'keys').why, /fetch-depth: 0/);
});

test('a scanner that fetches its rules gets a second try', async (t) => {
  const ctx = context(t, { answers: { semgrep: [{ code: 7, stderr: 'network' }, CLEAN.semgrep] } });
  assert.equal(find(await scan.runAll(ctx), 'code').state, 'clean');
  assert.equal(ctx.calls.filter((c) => c[0] === 'semgrep').length, 2);
});

test('settings: two scanners look at them, so one of them missing is a note and both is blind', async (t) => {
  const results = await scan.runAll(context(t, { answers: { semgrep: { code: 2 } } }));
  assert.equal(find(results, 'settings').state, 'clean');
  assert.match(find(results, 'settings').note, /only in part/);
  const none = await scan.runAll(context(t, { answers: { semgrep: { code: 2 }, trivy: { code: 1 } } }));
  assert.equal(find(none, 'settings').state, 'blind');
});

test('packages: who is asked, and when nobody could answer', () => {
  const list = [{ severity: 'high', name: 'a' }];
  const alerts = { findings: list };
  const off = { error: 'Dependabot alerts are switched off' };
  const trivy = { packages: [], error: '' };
  const say = (x) => { const r = scan.packagesResult({ alerts, trivy, noLock: [], ...x }); return [r.state, r.count, r.note || r.why]; };
  assert.deepEqual(say({}), ['found', 1, "GitHub's alert list"]);
  assert.deepEqual(say({ trivy: { error: 'no database' } }), ['found', 1, "GitHub's alert list"]);
  // A pull request does not use the list, so it never fails over it.
  assert.deepEqual(say({ alerts: null }), ['clean', 0, 'lock files, read with Trivy']);
  assert.deepEqual(say({ alerts: null, noLock: ['NuGet'] }), ['clean', 0, 'lock files, read with Trivy. NuGet has no lock file, so only a scan of the default branch can check it']);
  assert.deepEqual(say({ alerts: off }), ['clean', 0, 'lock files, read with Trivy']);
  assert.deepEqual(say({ alerts: off, noLock: ['NuGet'] }), ['blind', 0, "NuGet packages have no lock file to read, and GitHub's alert list is not readable (Dependabot alerts are switched off)"]);
  assert.equal(say({ alerts: off, trivy: { error: 'no database' } })[0], 'blind');
  assert.deepEqual(say({ alerts: null, trivy: { error: 'no database' } }), ['blind', 0, 'no database']);
});

test('packages without a lock file are noticed, for the managers that are in use', () => {
  const files = { 'app/App.csproj': '<PackageReference Include="X" />', 'tool/Tool.csproj': '<Project />', 'package.json': '{"dependencies":{"a":"1"}}', 'package-lock.json': '{}', 'requirements.txt': 'a==1' };
  assert.deepEqual(scan.withoutLock(Object.keys(files), (f) => files[f]), ['NuGet']);
  assert.deepEqual(scan.withoutLock(['package.json'], () => '{"name":"x","dependencies":{}}'), []);
  assert.deepEqual(scan.withoutLock(['package.json'], () => '{"devDependencies": {\n "a": "1"}}'), ['npm']);
  assert.deepEqual(scan.withoutLock(['a.csproj', 'packages.lock.json'], () => '<PackageReference'), []);
});

test('what a scanner says stays on one line of the log', () => {
  assert.equal(scan.said(scan.blind('code', 'it broke\n::error::boo')), 'Code: could not look: it broke ::error::boo');
  assert.equal(scan.said(scan.counted('ruff', 2, { note: '1 lint' })), 'Ruff (Python): 2 found (1 lint)');
});

test("GitHub's alert list: all pages, and a refusal in words", async () => {
  const page = (body, headers, status = 200) => new Response(JSON.stringify(body), { status, headers });
  const pages = [page([{ number: 1 }], { link: '<https://api/x?after=2>; rel="next"' }), page([{ number: 2 }])];
  const seen = [];
  const reader = (fetch) => ({ repo: 'o/r', token: 't', github: github({ token: 't', api: 'https://api', wait: 1, fetch }) });
  const got = await scan.readAlerts(reader(async (url) => (seen.push(url), pages.shift())));
  assert.equal(got.findings.length, 2);
  assert.deepEqual(seen, ['https://api/repos/o/r/dependabot/alerts?state=open&per_page=100', 'https://api/x?after=2']);
  const refuse = (message, status = 403) => scan.readAlerts(reader(async () => page({ message }, {}, status)));
  assert.match((await refuse('Dependabot alerts are disabled for this repository.')).error, /switched off/);
  assert.match((await refuse('Resource not accessible by integration')).error, /vulnerability-alerts: read/);
  assert.match((await refuse('Server Error', 502)).error, /answered 502/);
  assert.match((await scan.readAlerts({ repo: 'o/r' })).error, /no token/);
});

test('our key rules go on top of the settings the repository has', () => {
  assert.match(scan.gitleaksConfig('', '/r/.gitleaks.toml'), /^\[extend\]\nuseDefault = true/);
  assert.match(scan.gitleaksConfig('[extend]\nuseDefault = true\n[allowlist]\npaths = ["a"]', '/r/.gitleaks.toml'), /^\[extend\]\npath = '\/r\/.gitleaks.toml'/);
  // One step deeper and Gitleaks would drop its own rules.
  assert.equal(scan.gitleaksConfig('[extend]\npath = "shared.toml"', '/r/.gitleaks.toml'), null);
});

test('Rust: a workspace is one project, and its system libraries are known', () => {
  assert.deepEqual(scan.outermost(['Cargo.toml', 'crates/a/Cargo.toml'], 'Cargo.toml'), ['']);
  assert.deepEqual(scan.outermost(['src-tauri/Cargo.toml', 'tools/x/Cargo.toml', 'tools/x/y/Cargo.toml'], 'Cargo.toml'), ['src-tauri', 'tools/x']);
  assert.deepEqual(scan.linuxLibraries('name = "alsa-sys"\nname = "serde"'), ['libasound2-dev']);
  assert.deepEqual(scan.linuxLibraries(''), []);
});

test('Rust: a build that breaks is a reason, not a zero', async (t) => {
  const broken = JSON.stringify({ reason: 'compiler-message', message: { level: 'error', message: 'no such field', code: { code: 'E0609' }, spans: [] } });
  const results = await scan.runAll(context(t, {
    files: { 'Cargo.toml': '[package]', 'src/main.rs': 'fn main() {}' },
    answers: { cargo: [{ code: 0 }, { code: 101, stdout: broken }] },
  }));
  assert.match(find(results, 'rust').why, /does not build on Linux: no such field/);
});

test('ESLint runs with the package manager of the project, without install scripts, and never on us', () => {
  const pnpm = scan.eslintCommands(['pnpm-lock.yaml'], { packageManager: 'pnpm@10.2.0+sha512.abc' });
  assert.deepEqual(pnpm.install.slice(0, 3), ['npx', '--yes', 'pnpm@10.2.0']);
  for (const files of [['pnpm-lock.yaml'], ['yarn.lock'], ['package-lock.json'], []]) {
    const { install, lint } = scan.eslintCommands(files, {});
    assert.ok(install.includes('--ignore-scripts'));
    assert.ok(lint.includes('.securecheck/**'));
  }
});

test('em dashes count in added lines only', () => {
  const dash = String.fromCharCode(0x2014);
  assert.deepEqual(scan.emDashes(`+++ b/a.md\n+one ${dash} two\n-old ${dash} line\n+fine - line\n+++ b/b.md\n+${dash}\n`), ['a.md', 'b.md']);
});

test('public or private: the event says it, else the API, and nobody knowing is not "private"', async () => {
  const api = (body, status) => ({ repo: 'o/r', github: github({ token: 't', wait: 1, fetch: async () => new Response(JSON.stringify(body), { status }) }) });
  assert.equal(await scan.visibility({ repository: { private: false } }, {}), true);
  assert.equal(await scan.visibility({}, api({ private: true })), false);
  assert.equal(await scan.visibility({}, api({ message: 'Not Found' }, 404)), null);
  assert.equal(await scan.visibility({}, api({ message: 'Server Error' }, 500)), null);
});
