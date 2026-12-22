import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as p from './parse.mjs';

const leak = (over) => ({ RuleID: 'generic-api-key', Description: 'Detected a Generic API Key.', File: 'src/app.ts', StartLine: 4, Commit: 'a1b2c3d4e5f6a7b8', Secret: 'REDACTED', ...over });

test('a key counts once per place, however often the history repeats it', () => {
  const found = p.parseGitleaks([leak(), leak({ Commit: 'ffff' }), leak({ File: 'src/other.ts' })]);
  assert.equal(found.length, 2);
  assert.equal(found[0].times, 2);
  assert.equal(found[0].severity, 'critical');
});

test('random text in a test file is listed but does not raise the alarm, a known kind of key does', () => {
  const [guess, real] = p.parseGitleaks([
    leak({ File: 'test/fixtures/session.ts' }),
    leak({ File: 'test/fixtures/session.ts', RuleID: 'stripe-access-token' }),
  ]);
  assert.equal(guess.severity, 'low');
  assert.equal(real.severity, 'critical');
});

test('test paths are told from product paths', () => {
  for (const path of ['test/a.ts', 'src/__tests__/a.ts', 'src/a.test.ts', 'src/a.spec.tsx', 'pkg/a_test.go', 'tests/test_a.py', 'Api.Tests/UserTests.cs', 'Api/UserTest.cs']) {
    assert.ok(p.isTestPath(path) && p.isSidePath(path), path);
  }
  for (const path of ['src/latest/a.ts', 'src/contest.ts', 'src/attestation.ts', 'server/Program.cs', 'src/testing.ts', 'Handlers/GetLatest.cs', 'Handlers/Contests.cs']) {
    assert.ok(!p.isTestPath(path) && !p.isSidePath(path), path);
  }
  // Code that shows how something is used gets read like any other, and a random string in it is made up.
  for (const path of ['examples/demo.js', 'src/samples/upload.ts']) assert.ok(!p.isTestPath(path) && p.isSidePath(path), path);
});

test('written by a tool, or by hand in a folder with a name like that', () => {
  for (const path of ['node_modules/a/b.js', 'web/dist/app.js', 'src/generated/api.ts', 'src-tauri/gen/schemas/x.json', 'lib/a.min.js', 'app.bundle.js', 'ds/bundle.css', 'Form.Designer.cs', 'Cargo.lock', 'a/package-lock.json']) {
    assert.ok(p.isGeneratedPath(path), path);
  }
  for (const path of ['src/bin/server.rs', 'bin/cli.js', 'app/api/build/route.ts', 'target/x.rs', 'src/routes/bundles.js', 'scripts/bundle-dist.mjs', 'src/gen/token.ts', 'src/out/a.ts']) {
    assert.ok(!p.isGeneratedPath(path), path);
  }
});

const hit = (over) => ({ check_id: 'javascript.lang.security.audit.thing.thing', path: 'src/a.js', start: { line: 3 }, extra: { severity: 'WARNING', message: 'Something may be wrong here. Read more.' }, ...over });

test('Semgrep hints are split into code and settings', () => {
  const { findings, scanned, partly } = p.parseSemgrep({
    results: [hit(), hit({ path: 'Dockerfile' }), hit({ path: '.github\\workflows\\ci.yml' })],
    errors: [{ path: 'src/a.js', type: 'Timeout' }, { path: 'src/a.js', type: 'Timeout' }],
    paths: { scanned: ['src/a.js', 'Dockerfile'] },
  });
  assert.deepEqual(findings.map((f) => f.check), ['code', 'settings', 'settings']);
  assert.equal(findings[0].text, 'Something may be wrong here');
  assert.equal(findings[0].severity, 'medium');
  assert.deepEqual([scanned, partly], [2, 1]);
});

test('a tag of an action by GitHub, or by the owner, is not a hint. One by anybody else is', () => {
  const lines = { 1: '      - uses: actions/checkout@v7', 2: '        uses: MyName/thing@v1', 3: '      - uses: somebody/else@v1' };
  const { findings } = p.parseSemgrep(
    {
      results: [1, 2, 3].map((line) => hit({ check_id: 'yaml.x.github-actions-mutable-action-tag', path: '.github/workflows/ci.yml', start: { line } })),
      paths: { scanned: ['.github/workflows/ci.yml'] },
    },
    { owner: 'myname', lineOf: (_, n) => lines[n] },
  );
  assert.deepEqual(findings.map((f) => f.line), [3]);
});

test('a Semgrep run that read nothing is not a clean one', () => {
  assert.throws(() => p.parseSemgrep({ results: [], paths: { scanned: [] } }), /read no files/);
  assert.throws(() => p.parseSemgrep({}), /no results/);
});

test('Trivy: packages, settings, and only the licences that ask something of your code', () => {
  const { packages, settings, licences, lists } = p.parseTrivy({
    SchemaVersion: 2,
    Results: [
      { Target: 'package-lock.json', Class: 'lang-pkgs', Vulnerabilities: [{ VulnerabilityID: 'CVE-2026-1', PkgName: 'left', InstalledVersion: '1.0.0', FixedVersion: '1.0.1', Severity: 'HIGH', Title: 'left: bad. Very.' }] },
      { Target: 'Dockerfile', Class: 'config', Misconfigurations: [{ ID: 'DS002', Title: 'Image user should not be root', Severity: 'HIGH', Status: 'FAIL' }, { ID: 'DS003', Severity: 'LOW', Status: 'PASS' }] },
      { Target: 'package-lock.json', Class: 'license', Licenses: [{ Name: 'MIT', Category: 'notice' }, { Name: 'AGPL-3.0', Category: 'forbidden', PkgName: 'copy' }] },
    ],
  });
  assert.deepEqual(packages.map((f) => [f.name, f.fix, f.severity]), [['left', '1.0.1', 'high']]);
  assert.deepEqual(settings.map((f) => f.rule), ['DS002']);
  assert.deepEqual(licences.map((f) => f.text), ['copy is under AGPL-3.0']);
  assert.deepEqual(lists, ['package-lock.json']);
  assert.throws(() => p.parseTrivy({}), /not a Trivy report/);
});

test('a licence counts when it asks for your own code, once per package', () => {
  for (const name of ['GPL-3.0-only', 'AGPL-3.0', 'SSPL-1.0', 'EUPL-1.2', 'CC-BY-SA-4.0', '(MIT AND GPL-2.0)', 'GPL-2.0 OR AGPL-3.0',
    '(MIT OR Apache-2.0) AND GPL-3.0', 'GPL-3.0 AND (MIT OR Apache-2.0)', '((MIT OR X11) AND (GPL-3.0 OR AGPL-3.0))']) assert.ok(p.isCopyleft(name), name);
  for (const name of ['MIT', 'LGPL-3.0-or-later', 'MPL-2.0', 'WTFPL', 'CC-BY-4.0', '(MIT OR GPL-3.0)', 'Apache-2.0 AND LGPL-2.1', 'GPL-2.0-with-classpath-exception',
    '(MIT AND GPL-3.0) OR Apache-2.0', 'MIT OR (GPL-3.0 AND BSD-3-Clause)', 'MIT AND (GPL-2.0 WITH Classpath-exception-2.0)']) assert.ok(!p.isCopyleft(name), name);
  const list = (Target, ...names) => ({ Target, Class: 'license', Licenses: names.map((Name) => ({ Name, Category: 'restricted', PkgName: 'copy' })) });
  const { licences } = p.parseTrivy({ SchemaVersion: 2, Results: [list('package-lock.json', 'GPL-3.0', 'LGPL-3.0'), list('web/package-lock.json', 'GPL-3.0')] });
  assert.deepEqual(licences.map((f) => [f.text, f.file]), [['copy is under GPL-3.0', 'package-lock.json']]);
});

test("GitHub's alerts", () => {
  const [a] = p.parseAlerts([{
    number: 7, html_url: 'https://github.com/o/r/security/dependabot/7',
    dependency: { package: { name: 'left' }, manifest_path: 'package-lock.json', scope: 'development' },
    security_advisory: { ghsa_id: 'GHSA-1', cve_id: null, summary: 'Bad thing', severity: 'medium' },
    security_vulnerability: { severity: 'critical', first_patched_version: null },
  }]);
  assert.deepEqual([a.name, a.severity, a.rule, a.fix, a.devOnly, a.alert], ['left', 'critical', 'GHSA-1', '', true, 7]);
  assert.throws(() => p.parseAlerts({ message: 'Not Found' }));
});

test('ruff format: the exit code decides, so new wording can not turn into a zero', () => {
  assert.equal(p.parseRuffFormat({ code: 0, stdout: '34 files already formatted\n' }), 0);
  assert.equal(p.parseRuffFormat({ code: 1, stdout: 'Would reformat: a.py\n12 files would be reformatted, 22 files already formatted\n' }), 12);
  assert.equal(p.parseRuffFormat({ code: 1, stdout: '1 file would be reformatted\n' }), 1);
  assert.throws(() => p.parseRuffFormat({ code: 1, stdout: 'something else' }));
  assert.throws(() => p.parseRuffFormat({ code: 2, stdout: '' }));
});

test('cargo fmt counts files, and a missing toolchain is not a tidy project', () => {
  const stdout = 'Diff in /repo/src/a.rs:12:\n-x\n+y\nDiff in /repo/src/a.rs:40:\n-x\nDiff in /repo/src/b.rs:1:\n';
  assert.equal(p.parseCargoFmt({ code: 1, stdout, stderr: '' }), 2);
  assert.equal(p.parseCargoFmt({ code: 0, stdout: '', stderr: '' }), 0);
  assert.throws(() => p.parseCargoFmt({ code: 1, stdout: '', stderr: "error: toolchain '1.99' is not installed" }), /toolchain/);
});

const message = (level, text, code, file = 'src/a.rs', line = 1) => JSON.stringify({
  reason: 'compiler-message', message: { level, message: text, rendered: `${level}: ${text}`, code: code && { code }, spans: [{ is_primary: true, file_name: file, line_start: line }] },
});

test('clippy: one lint per place, also when the project made it an error', () => {
  const stdout = [
    message('warning', 'needless', 'clippy::needless_return'),
    message('warning', 'needless', 'clippy::needless_return'),
    message('error', 'unused', 'unused_variables', 'src/b.rs', 9),
    message('error', 'aborting due to 1 previous error', null),
    JSON.stringify({ reason: 'build-finished', success: false }),
  ].join('\n');
  assert.deepEqual(p.parseClippy({ code: 101, stdout, stderr: '' }), { count: 2, broken: '', messages: ['warning: needless', 'error: unused'] });
});

test('clippy: a build that broke says on what', () => {
  assert.equal(p.parseClippy({ code: 101, stdout: message('error', 'cannot find type `Foo`', 'E0412'), stderr: '' }).broken, 'cannot find type `Foo`');
  const stderr = 'warning: x\nerror: failed to run custom build command for `alsa-sys v0.3.1`\n\nCaused by: ...';
  assert.match(p.parseClippy({ code: 101, stdout: '', stderr }).broken, /alsa-sys/);
  const script = "error: failed to run custom build command for `app v0.1.0 (/home/runner/work/app)`\n\nCaused by:\n  process didn't exit successfully: `x` (exit status: 1)\n  --- stdout\n  cargo:rustc-cfg=desktop\n\n  --- stderr\n  thread 'main' panicked at build.rs:2:\n  resource path `bin/helper` doesn't exist\n  note: run with `RUST_BACKTRACE=1`\nwarning: build failed";
  assert.equal(p.parseClippy({ code: 101, stdout: '', stderr: script }).broken, "failed to run custom build command for `app v0.1.0`: resource path `bin/helper` doesn't exist");
  assert.deepEqual(p.parseClippy({ code: 0, stdout: '', stderr: '' }), { count: 0, broken: '', messages: [] });
});

test('dotnet format, ESLint, jscpd and lizard', () => {
  assert.equal(p.parseDotnetFormat([{ FilePath: 'a.cs', FileChanges: [1, 2] }, { FilePath: 'a.cs' }, { FilePath: 'b.cs' }]), 2);
  assert.equal(p.parseEslint([{ messages: [1, 2] }, { messages: [] }]), 2);
  assert.deepEqual(p.parseJscpd({ statistics: { total: { clones: 3, duplicatedLines: 90 } } }), { blocks: 3, lines: 90 });
  assert.throws(() => p.parseJscpd({}));
  const lines = './src/a.ts:10: warning: small has 20 NLOC, 16 CCN, 100 token\n./src/b.ts:3: warning: big has 90 NLOC, 40 CCN, 900 token\n';
  assert.deepEqual(p.parseLizard(lines).map((f) => [f.file, f.line, f.ccn]), [['src/b.ts', 3, 40], ['src/a.ts', 10, 16]]);
});

test('a long message is cut to its first sentence', () => {
  assert.equal(p.firstSentence('One  thing.\n Two things.'), 'One thing');
  assert.equal(p.firstSentence('x'.repeat(500)).length, 200);
  assert.equal(p.firstSentence(undefined), '');
  assert.equal(p.lastLine('a\nb\n\n'), 'b');
});
