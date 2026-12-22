import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
      const out = args[args.findIndex((a) => ['--output', '--report-path', '--output-file'].includes(a)) + 1];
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
    keys: 'clean', packages: 'skipped', code: 'clean', settings: 'clean', eslint: 'skipped', ruff: 'skipped',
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
  assert.deepEqual([s.keys, s.code, s.complexity, s.licences, s.duplicates], ['blind', 'blind', 'blind', 'clean', 'clean']);
  assert.match(find(results, 'keys').why, /could not be installed: the download answered 503/);
  assert.equal(find(results, 'code').why, 'semgrep: Invalid rule schema');
});

test('a scanner that ends well but leaves no report is blind', async (t) => {
  const results = await scan.runAll(context(t, { answers: { gitleaks: { stderr: '' }, jscpd: {} } }));
  assert.equal(find(results, 'keys').why, 'gitleaks.json was never written');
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

test('settings: two scanners look at them, and without one of them it is not the whole picture', async (t) => {
  const root = { ID: 'DS002', Title: 'Image user should not be root', Severity: 'HIGH', Status: 'FAIL' };
  const trivy = { report: { SchemaVersion: 2, Results: [{ Target: 'Dockerfile', Class: 'config', Misconfigurations: [root] }] } };
  const settings = async (answers) => find(await scan.runAll(context(t, { answers })), 'settings');
  assert.deepEqual((({ state, count }) => [state, count])(await settings({ trivy })), ['found', 1]);
  const half = await settings({ trivy, semgrep: { code: 2, stderr: 'no rules' } });
  assert.deepEqual([half.state, half.why, half.count, half.findings.map((f) => f.rule)], ['blind', 'semgrep: no rules', 1, ['DS002']]);
  assert.deepEqual((({ state, why }) => [state, why])(await settings({ trivy: { code: 1 } })), ['blind', 'trivy: it stopped with code 1']);
});

test('packages: who is asked, and when nobody could answer', () => {
  const list = [{ severity: 'high', name: 'a' }];
  const alerts = { findings: list };
  const off = { error: 'Dependabot alerts are switched off' };
  const trivy = { packages: [], lists: ['package-lock.json'], error: '' };
  const nothingRead = { packages: [], lists: [], error: '' };
  const here = { used: ['npm'], unlocked: [] };
  const open = { used: ['npm', 'NuGet'], unlocked: ['NuGet'] };
  const say = (x) => { const r = scan.packagesResult({ alerts, trivy, here, ...x }); return [r.state, r.count, r.note || r.why]; };
  assert.deepEqual(say({}), ['found', 1, "GitHub's alert list"]);
  assert.deepEqual(say({ here: open }), ['found', 1, "GitHub's alert list. Without a lock file it knows only part of what is installed: NuGet"]);
  assert.deepEqual(say({ trivy: { error: 'no database' } }), ['found', 1, "GitHub's alert list"]);
  // A pull request does not use the list, so it never fails over it.
  assert.deepEqual(say({ alerts: null }), ['clean', 0, 'lock files, read with Trivy']);
  assert.deepEqual(say({ alerts: null, here: open }), ['clean', 0, 'lock files, read with Trivy. There is no lock file that can be read for NuGet, so only a scan of the default branch can check that']);
  assert.deepEqual(say({ alerts: off }), ['clean', 0, 'lock files, read with Trivy']);
  assert.deepEqual(say({ alerts: off, here: open }), ['blind', 0, "no lock file that can be read for NuGet, and GitHub's alert list is not readable (Dependabot alerts are switched off)"]);
  assert.equal(say({ alerts: off, trivy: { error: 'no database' } })[0], 'blind');
  assert.deepEqual(say({ alerts: null, trivy: { error: 'no database' } }), ['blind', 0, 'no database']);
  // Nothing found because nothing was read is not the same as nothing found.
  const unread = { used: ['npm'], unlocked: ['npm'] };
  assert.deepEqual(say({ alerts: null, trivy: nothingRead, here: unread }), ['skipped', 0, 'no lock file that can be read for npm, so only a scan of the default branch can check that']);
  assert.equal(say({ alerts: off, trivy: nothingRead, here: unread })[0], 'blind');
  assert.deepEqual(say({ alerts: off, trivy: nothingRead, here: { used: [], unlocked: [] } }), ['skipped', 0, 'no packages']);
});

test('packages without a lock file are noticed, folder by folder', () => {
  const look = (files) => scan.packagesHere(Object.keys(files), (f) => files[f]);
  const npm = '{"dependencies": {\n "a": "1"}}';
  const nuget = '<PackageReference Include="X" />';
  assert.deepEqual(look({ 'app/App.csproj': nuget, 'tool/Tool.csproj': '<Project />', 'package.json': npm, 'package-lock.json': '{}', 'requirements.txt': 'a==1' }), { used: ['npm', 'NuGet', 'Python'], unlocked: ['NuGet'] });
  assert.deepEqual(look({ 'package.json': '{"name":"x","dependencies":{}}' }), { used: [], unlocked: [] });
  // The lock file of a workspace counts for the folders inside it, and for no others.
  assert.deepEqual(look({ 'package.json': npm, 'package-lock.json': '{}', 'packages/a/package.json': npm }).unlocked, []);
  assert.deepEqual(look({ 'web/package.json': npm, 'web/package-lock.json': '{}', 'api/package.json': npm }).unlocked, ['npm in api/']);
  assert.deepEqual(look({ 'web/package-lock.json': '{}', 'package.json': npm, 'api/package.json': npm }).unlocked, ['npm in the root and 1 more']);
  assert.deepEqual(look({ 'a/a.csproj': nuget, 'a/packages.lock.json': '{}', 'Directory.Packages.props': '<x/>', 'b/b.csproj': nuget }).unlocked, []);
  // "flask" or "flask>=2" does not say which version is installed.
  for (const line of ['flask', 'flask>=2.0', 'flask<3', 'flask[async]>=2  # web', 'my-tool @ https://example.com/a.whl']) {
    assert.deepEqual(look({ 'requirements.txt': `# what it needs\n${line}\n` }), { used: ['Python'], unlocked: ['Python'] }, line);
  }
  assert.deepEqual(look({ Pipfile: '[packages]\nflask = "*"\n' }).unlocked, ['Python']);
  assert.deepEqual(look({ 'requirements.txt': '# nothing yet\n', 'pyproject.toml': '[tool.ruff]\nline-length = 100\nselect = ["F401"]\n' }).used, []);
  // One line without a version is enough, and what one file pins says nothing about another.
  assert.deepEqual(look({ 'requirements.txt': 'a==1\nb\n' }).unlocked, ['Python']);
  assert.deepEqual(look({ 'requirements.txt': 'a==1\n', 'requirements-dev.txt': 'pytest\n' }).unlocked, ['Python in the root']);
  assert.deepEqual(look({ 'requirements.txt': '-r base.txt\na==1 \\\n    --hash=sha256:0\n', 'requirements.in': 'a\n', 'pyproject.toml': 'dependencies = ["a"]\n' }).unlocked, []);
  assert.deepEqual(look({ 'requirements-dev.txt': 'pytest\n', 'uv.lock': 'version = 1\n' }).unlocked, []);
  for (const kind of ['dependencies', 'dev-dependencies', 'build-dependencies', 'workspace.dependencies', "target.'cfg(windows)'.dependencies", 'dependencies.serde']) {
    assert.deepEqual(look({ 'Cargo.toml': `[package]\nname = "x"\n\n[${kind}]\na = "1"\n` }).unlocked, ['Cargo'], kind);
  }
  assert.deepEqual(look({ 'tests/fixture/package.json': npm, 'node_modules/x/package.json': npm, 'examples/package.json': npm }).used, []);
});

test('packages: only a lock file that was read counts, also under its less usual names', async (t) => {
  const npm = '{"dependencies": {\n "a": "1"}}';
  const ctx = context(t, {
    files: { 'web/package.json': npm, 'web/package-lock.json': '{}', 'api/package.json': npm, 'api/npm-shrinkwrap.json': '{}' },
    answers: { trivy: { report: { SchemaVersion: 2, Results: [{ Target: 'web/package-lock.json', Class: 'lang-pkgs', Type: 'npm' }] } } },
  });
  ctx.event = 'pull_request';
  const { state, note } = find(await scan.runAll(ctx), 'packages');
  assert.deepEqual([state, note], ['clean', 'lock files, read with Trivy. There is no lock file that can be read for npm in api/, so only a scan of the default branch can check that']);
  const args = ctx.calls.find(([name]) => name === 'trivy');
  const patterns = args.filter((_, i) => args[i - 1] === '--file-patterns').map((p) => p.split(':'));
  assert.deepEqual(patterns.map(([kind]) => kind), ['pip', 'npm']);
  const taken = (file) => patterns.filter(([, pattern]) => new RegExp(pattern).test(file)).map(([kind]) => kind);
  assert.deepEqual([taken('requirements-dev.txt'), taken('api/npm-shrinkwrap.json'), taken('requirements.in'), taken('notes.txt')], [['pip'], ['npm'], [], []]);
});

test('what the linters say is kept for the download, without the source files ESLint copies along', async (t) => {
  const files = { 'package.json': '{}', 'eslint.config.js': '', 'a.py': 'x=1\n', 'Cargo.toml': '[package]\n', 'src/main.rs': 'fn main() {}\n' };
  const report = [{ filePath: 'a.js', messages: [{ ruleId: 'no-eval', line: 1 }], source: 'the whole file' }, { filePath: 'b.js', messages: [], source: 'the whole file' }];
  const lint = JSON.stringify({ reason: 'compiler-message', message: { level: 'warning', message: 'needless', rendered: 'warning: needless', code: { code: 'clippy::x' }, spans: [{ is_primary: true, file_name: 'src/main.rs', line_start: 1 }] } });
  const ctx = context(t, {
    files,
    answers: { npm: {}, npx: { report }, ruff: [{ stdout: '[{"code":"F401"}]' }, { code: 1, stdout: '1 file would be reformatted\n' }], cargo: [{}, { stdout: lint }] },
  });
  const results = await scan.runAll(ctx);
  assert.deepEqual(['eslint', 'ruff', 'rust'].map((id) => find(results, id).count), [1, 2, 1]);
  const kept = (name) => readFileSync(join(ctx.reports, name), 'utf8');
  assert.deepEqual(readdirSync(ctx.reports).sort(), ['complexity.txt', 'eslint.json', 'gitleaks.json', 'jscpd-report.json', 'ruff-format.txt', 'ruff.json', 'rust.txt', 'semgrep.json', 'trivy.json']);
  assert.ok(kept('eslint.json').includes('no-eval') && !kept('eslint.json').includes('the whole file') && !kept('eslint.json').includes('b.js'));
  assert.match(kept('rust.txt'), /^warning: needless/);

  const crashed = context(t, { files, answers: { npm: {}, npx: { code: 2, stderr: 'a plugin is missing', report } } });
  assert.equal(find(await scan.runAll(crashed), 'eslint').state, 'blind');
  assert.ok(!readdirSync(crashed.reports).includes('eslint.json'));
  const silent = context(t, { files, answers: { npm: {}, npx: {} } });
  assert.equal(find(await scan.runAll(silent), 'eslint').why, 'eslint.json was never written');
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
    // What is fetched for it has an exact version.
    for (const [cmd, yes, name] of [install, lint]) if (cmd === 'npx' && yes === '--yes') assert.match(name, /^(pnpm|yarn)@\d+\.\d+\.\d+$/);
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
