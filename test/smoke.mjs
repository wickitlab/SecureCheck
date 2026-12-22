// A repository of which every problem is known, for the real scanners.
//
//   node smoke.mjs make    builds it in the current folder
//   node smoke.mjs check   compares what the scan said with what is in it
//
// The keys are made up here and put together from pieces, so this file holds nothing that looks like one.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
// The same in every run. Gitleaks passes over a text that happens to hold a common word or no digit, and
// with a new one each time that made this fail once in 60 runs.
const made = (name, length, from = LETTERS) => [...createHash('shake256', { outputLength: length }).update(name).digest()].map((n) => from[n % from.length]).join('');

function files() {
  const branches = Array.from({ length: 16 }, (_, i) => `  if (n === ${i}) return '${made(`branch ${i}`, 3)}';`).join('\n');
  const twice = Array.from({ length: 14 }, (_, i) => `  total += row.amount${i} * row.rate${i} - row.discount${i};`).join('\n');
  return {
    // Three keys that look real, one of them only left in the history (see below).
    'config/live.js': `export const stripe = '${['sk', 'live', made('live', 24)].join('_')}';\n`,
    'config/notify.js': `export const hook = '${['https://discord.com/api', 'webhooks', made('channel', 18, '123456789'), made('webhook', 68)].join('/')}';\n`,
    // A guess: a test needs something that looks like a key.
    'test/helpers.js': `export const apiKey = '${made('guess', 32)}';\n`,
    // One the owner looked at and accepted.
    'docs/example.js': `export const stripe = '${['sk', 'live', made('accepted', 24)].join('_')}';\n`,
    '.gitleaks.toml': "[extend]\nuseDefault = true\n\n[allowlist]\npaths = ['''docs/example\\.js''']\n",

    'package.json': JSON.stringify({ name: 'known', private: true, type: 'module', dependencies: { lodash: '4.17.20' }, devDependencies: { eslint: '10.16.0' } }),
    // Lock files under their less usual names.
    'requirements-dev.txt': 'jinja2==2.10\n',
    'legacy/package.json': JSON.stringify({ name: 'legacy', private: true, dependencies: { minimist: '0.0.8' } }),
    'legacy/npm-shrinkwrap.json': JSON.stringify({
      name: 'legacy', lockfileVersion: 3, requires: true,
      packages: { '': { name: 'legacy', dependencies: { minimist: '0.0.8' } }, 'node_modules/minimist': { version: '0.0.8', resolved: 'https://registry.npmjs.org/minimist/-/minimist-0.0.8.tgz' } },
    }),
    'eslint.config.js': "export default [{ rules: { 'no-unused-vars': 'error' } }];\n",
    Dockerfile: 'FROM node:24\nCOPY . .\nCMD ["node", "src/first.js"]\n',
    'src/unused.js': 'const never = 1;\n',
    'src/branches.js': `export function branches(n) {\n${branches}\n  return '';\n}\n`,
    'src/first.js': `export function first(row) {\n  let total = 0;\n${twice}\n  return total;\n}\n`,
    'src/second.js': `export function second(row) {\n  let total = 0;\n${twice}\n  return total;\n}\n`,
    'tool/run.py': 'import os\nimport subprocess\n\ndef listing(name):\n    return subprocess.run(f"ls {name}", shell=True)\n',
    'ruff.toml': '[lint]\nselect = ["F401"]\n',
    'crate/Cargo.toml': '[package]\nname = "known"\nversion = "0.1.0"\nedition = "2024"\n',
    'crate/src/main.rs': 'fn double(n: u32) -> u32 {\n    return n * 2;\n}\n\nfn main() {\n  println!("{}", double(2));\n}\n',
    'app/Program.cs': 'class Program\n{\nstatic void Main() { }\n}\n',
  };
}

function make() {
  const git = (...args) => execFileSync('git', ['-c', 'user.name=ci', '-c', 'user.email=ci@example.com', ...args], { stdio: 'inherit' });
  const write = (path, text) => {
    mkdirSync(dirname(join('.', path)), { recursive: true });
    writeFileSync(path, text);
  };
  for (const [path, text] of Object.entries(files())) write(path, text);
  const lastWeek = new Date(Date.now() - 8 * 86_400_000).toISOString().slice(0, 10);
  execFileSync('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', `--before=${lastWeek}`], { stdio: 'inherit' });

  git('init', '-q', '-b', 'main');
  // The scan's own folder is not part of the repository, exactly as when somebody uses it.
  write('.git/info/exclude', '.securecheck\n');
  write('old.js', `export const token = '${['ghp', made('removed', 36)].join('_')}';\n`);
  git('add', '.');
  git('commit', '-qm', 'first');
  rmSync('old.js');
  git('add', '-A');
  git('commit', '-qm', 'remove the key');
}

const COUNTS = { eslint: 1, ruff: 2, rust: 2, csharp: 1, complexity: 1, duplicates: 1 };
const DOWNLOAD = 'complexity.txt dotnet-format.json eslint.json gitleaks.json jscpd-report.json ruff-format.txt ruff.json rust.txt semgrep.json summary.json';

function check() {
  const temp = process.env.RUNNER_TEMP;
  const { checks } = JSON.parse(readFileSync(join(temp, 'securecheck-work/results.json'), 'utf8'));
  const shown = readFileSync(join(temp, 'securecheck/summary.json'), 'utf8');
  const of = (id) => checks.find((c) => c.id === id);
  const wrong = [];
  const expect = (what, ok, got) => {
    console.log(`${ok ? 'ok   ' : 'WRONG'} ${what}${ok ? '' : `: ${JSON.stringify(got)}`}`);
    if (!ok) wrong.push(what);
  };

  for (const c of checks) expect(`${c.name} could look`, c.state !== 'blind', c.why);
  const keys = (severity) => of('keys').findings.filter((f) => (f.severity === 'low') === (severity === 'low')).map((f) => f.file).sort();
  expect('the three keys, also the one that was removed', String(keys('critical')) === 'config/live.js,config/notify.js,old.js', keys('critical'));
  expect('the made-up one in a test is only a guess', String(keys('low')) === 'test/helpers.js', keys('low'));
  const lodash = of('packages').findings.filter((f) => f.name === 'lodash' && f.severity === 'high' && f.fix);
  expect('the hole in lodash, with the version that fixes it', lodash.length > 0, of('packages').findings);
  for (const [name, file] of [['jinja2', 'requirements-dev.txt'], ['minimist', 'legacy/npm-shrinkwrap.json']]) {
    expect(`the hole in ${name}, from ${file}`, of('packages').findings.some((f) => f.name === name && f.file === file), of('packages').note);
  }
  expect('the container that runs as root', of('settings').findings.some((f) => f.file === 'Dockerfile'), of('settings').findings);
  expect('the shell command built from a name', of('code').findings.some((f) => f.file === 'tool/run.py'), of('code').findings);
  for (const [id, count] of Object.entries(COUNTS)) expect(`${of(id).name}: ${count}`, of(id).count === count, [of(id).count, of(id).note]);
  const named = ['lodash', 'jinja2', 'minimist'].filter((name) => shown.includes(name));
  expect('a public page does not name the holes', !named.length, named);
  const kept = readdirSync(join(temp, 'securecheck')).sort().join(' ');
  expect('the download has what every scanner said, except for the holes', kept === DOWNLOAD, kept);
  assert.deepEqual(wrong, []);
}

({ make, check })[process.argv[2]]();
