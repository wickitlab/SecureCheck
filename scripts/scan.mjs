// Runs every check and writes results.json. Each check ends in one of four states:
//
//   clean    it looked and found nothing
//   found    it looked and found something
//   blind    it could not look, and says why. Never counted as clean
//   skipped  there is nothing for it to look at here
//
// Security checks decide whether you hear from SecureCheck (see report.mjs). Quality checks are
// counted for the report and never raise the alarm.
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { changeRange, gitIn, isFullRun, isNewLine, newCommits, readEvent } from './changes.mjs';
import * as parse from './parse.mjs';
import { run } from './run.mjs';
import { installAll } from './tools.mjs';
import { github } from './web.mjs';

const SOURCE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPLEX = 15;

export const CHECKS = {
  keys: { name: 'Keys', kind: 'security' },
  packages: { name: 'Packages', kind: 'security' },
  code: { name: 'Code', kind: 'security' },
  settings: { name: 'Settings', kind: 'security' },
  ai: { name: 'AI review', kind: 'security' },
  eslint: { name: 'ESLint', kind: 'quality' },
  ruff: { name: 'Ruff (Python)', kind: 'quality' },
  rust: { name: 'Clippy and rustfmt (Rust)', kind: 'quality' },
  csharp: { name: 'C# formatting', kind: 'quality' },
  complexity: { name: 'Complex functions', kind: 'quality' },
  duplicates: { name: 'Duplicated code', kind: 'quality' },
  licences: { name: 'Copyleft licences', kind: 'quality' },
  style: { name: 'Em dashes in new lines', kind: 'quality' },
};

const result = (id, state, more = {}) => ({ id, ...CHECKS[id], state, count: 0, findings: [], why: '', note: '', ...more });
export const looked = (id, findings, more = {}) =>
  result(id, findings.length ? 'found' : 'clean', { count: findings.length, findings, ...more });
export const counted = (id, count, more = {}) => result(id, count ? 'found' : 'clean', { count, ...more });
export const blind = (id, why, more = {}) => result(id, 'blind', { why, ...more });
export const skipped = (id, why) => result(id, 'skipped', { why });

/** Runs a scanner and hands its output over, or throws the reason there is none. */
async function scanner(ctx, name, args, { cwd = ctx.root, ok = [0], tries = 1, ...opts } = {}) {
  const tool = ctx.tools[name] ? await ctx.tools[name] : { path: name };
  if (tool.error) throw new Error(`${name} could not be installed: ${tool.error}`);
  const done = await ctx.run(tool.path, args, { cwd, ...opts });
  if (!done.failed && ok.includes(done.code)) return done;
  // The ones that fetch their rules from the internet get a second chance before they count as blind.
  if (tries > 1 && !done.failed) return scanner(ctx, name, args, { cwd, ok, tries: tries - 1, ...opts });
  throw new Error(done.failed || parse.lastLine(done.stderr) || `${name} stopped with code ${done.code}`);
}

function readReport(ctx, file) {
  const path = join(ctx.reports, file);
  if (!existsSync(path)) throw new Error('it wrote no report');
  return JSON.parse(readFileSync(path, 'utf8'));
}

const text = (ctx, file) => {
  try {
    return readFileSync(join(ctx.root, file), 'utf8');
  } catch {
    return '';
  }
};

// ---- Keys -------------------------------------------------------------------------------------

// Kinds of key Gitleaks has no rule for.
const EXTRA_KEY_RULES = `
[[rules]]
id = "discord-webhook-url"
description = "Discord webhook address, anyone who has it can post in the channel"
regex = '''https://(?:(?:ptb|canary)\\.)?discord(?:app)?\\.com/api/(?:v\\d+/)?webhooks/\\d{17,20}/([A-Za-z0-9_-]{60,80})'''
secretGroup = 1
keywords = ["/webhooks/"]

[[rules]]
id = "supabase-secret-key"
description = "Supabase secret key, full access to the project"
regex = '''\\b(sb_secret_[A-Za-z0-9_-]{20,64})'''
secretGroup = 1
keywords = ["sb_secret_"]
`;

/**
 * Our extra rules on top of the repository's own .gitleaks.toml, or of the built-in rules when it has
 * none. Gitleaks follows such a chain two files deep, so a file that itself points at another one is
 * used as it is: adding a step would silently drop the built-in rules.
 */
export function gitleaksConfig(own, ownPath) {
  if (own && /^\s*path\s*=/m.test(own.split(/^\s*\[extend\]/m)[1]?.split(/^\s*\[/m)[0] ?? '')) return null;
  return `[extend]\n${own ? `path = '${ownPath}'` : 'useDefault = true'}\n${EXTRA_KEY_RULES}`;
}

async function keys(ctx) {
  if (ctx.git('rev-parse', '--is-shallow-repository').trim() === 'true') {
    throw new Error('only part of the history is checked out (give actions/checkout fetch-depth: 0)');
  }
  const own = join(ctx.root, '.gitleaks.toml');
  const config = gitleaksConfig(text(ctx, '.gitleaks.toml'), own);
  const path = config ? join(ctx.work, 'gitleaks.toml') : own;
  if (config) writeFileSync(path, config);
  const { stderr } = await scanner(ctx, 'gitleaks', ['git', '--redact', '--no-banner', '--no-color', '--config', path,
    '--report-format', 'json', '--report-path', join(ctx.reports, 'gitleaks.json'), '--exit-code', '0', '.']);
  const commits = /(\d+) commits scanned/.exec(stderr)?.[1];
  if (commits === '0') throw new Error('Gitleaks read no commits');
  return [looked('keys', parse.parseGitleaks(readReport(ctx, 'gitleaks.json')), { note: commits ? `${commits} commits` : '' })];
}

// ---- Code and settings ------------------------------------------------------------------------

async function code(ctx) {
  await scanner(ctx, 'semgrep', ['scan', '--config', 'auto', '--quiet', '--exclude', '.securecheck',
    '--json', '--output', join(ctx.reports, 'semgrep.json'), '.'], { minutes: 12, tries: 2 });
  const lineOf = (file, n) => text(ctx, file).split('\n')[n - 1] ?? '';
  const { findings, scanned, partly } = parse.parseSemgrep(readReport(ctx, 'semgrep.json'), { owner: ctx.owner, lineOf });
  const note = `${scanned} files${partly ? `, ${partly} of them only in part` : ''}`;
  ctx.settings.push(...findings.filter((f) => f.check === 'settings'));
  return [looked('code', findings.filter((f) => f.check === 'code'), { note })];
}

// ---- Packages ---------------------------------------------------------------------------------

// A manager in use, and what a scanner needs to know which versions are installed.
const MANAGERS = [
  { name: 'npm', used: /(^|\/)package\.json$/, inside: /"(dev|optional|peer)?dependencies"\s*:\s*\{\s*"/i, lock: /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/ },
  { name: 'NuGet', used: /\.(cs|fs|vb)proj$/, inside: /<PackageReference/, lock: /(^|\/)(packages\.lock\.json|packages\.config|[^/]*Packages\.props)$/ },
  { name: 'Cargo', used: /(^|\/)Cargo\.toml$/, inside: /^\[(.*\.)?dependencies/m, lock: /(^|\/)Cargo\.lock$/ },
  { name: 'Python', used: /(^|\/)(requirements[^/]*\.(txt|in)|pyproject\.toml|Pipfile)$/, inside: /^\s*["']?[A-Za-z0-9][\w.-]*(\[.*\])?\s*[=<>~!]=|dependencies/m, lock: /(^|\/)(requirements[^/]*\.txt|poetry\.lock|uv\.lock|Pipfile\.lock|pylock\.toml)$/ },
  { name: 'pub', used: /(^|\/)pubspec\.yaml$/, inside: /^dependencies:/m, lock: /(^|\/)pubspec\.lock$/ },
  { name: 'Go', used: /(^|\/)go\.mod$/, inside: /require/, lock: /(^|\/)go\.mod$/ },
];

/** Package managers this repository uses but keeps no lock file for. */
export function withoutLock(files, read) {
  return MANAGERS
    .filter((m) => files.some((f) => m.used.test(f) && !parse.isGeneratedPath(f) && m.inside.test(read(f))) && !files.some((f) => m.lock.test(f)))
    .map((m) => m.name);
}

export async function readAlerts({ repo, token, github: gh }) {
  if (!token) return { error: 'no token to read it with' };
  try {
    return { findings: parse.parseAlerts(await gh.all(`/repos/${repo}/dependabot/alerts?state=open&per_page=100`)) };
  } catch (err) {
    if (/disabled/i.test(err.message)) return { error: 'Dependabot alerts are switched off' };
    return { error: [403, 404].includes(err.status) ? 'the workflow needs "vulnerability-alerts: read"' : err.message };
  }
}

/**
 * GitHub's list knows every package manager, which version fixes a hole and what you dismissed, but
 * only for the default branch. In a pull request the lock files themselves are read, with Trivy.
 */
export function packagesResult({ event, alerts, trivy, noLock }) {
  if (!alerts.error && event !== 'pull_request') return looked('packages', alerts.findings, { note: "GitHub's alert list" });
  const missing = alerts.error ? `GitHub's alert list is not readable (${alerts.error})` : '';
  if (trivy.error) return blind('packages', [trivy.error, missing].filter(Boolean).join('; '));
  if (noLock.length && missing) {
    const why = `${noLock.join(' and ')} packages have no lock file to read, and ${missing}`;
    return blind('packages', why, { count: trivy.packages.length, findings: trivy.packages });
  }
  const rest = noLock.length ? `. ${noLock.join(' and ')} has no lock file and is only checked on the default branch` : '';
  return looked('packages', trivy.packages, { note: `lock files, read with Trivy${rest}` });
}

async function packages(ctx) {
  const [alerts, trivy] = await Promise.all([
    readAlerts(ctx),
    scanner(ctx, 'trivy', ['fs', '--quiet', '--format', 'json', '--output', join(ctx.reports, 'trivy.json'),
      '--scanners', 'vuln,misconfig,license', '--include-dev-deps', '--skip-dirs', '.securecheck',
      '--cache-dir', join(ctx.work, 'trivy-cache'), '.'], { minutes: 8, tries: 2 })
      .then(() => parse.parseTrivy(readReport(ctx, 'trivy.json')))
      .catch((err) => ({ error: err.message, settings: [], licences: [] })),
  ]);
  ctx.settings.push(...trivy.settings);
  return [
    packagesResult({ event: ctx.event, alerts, trivy, noLock: withoutLock(ctx.files, (f) => text(ctx, f)) }),
    trivy.error ? blind('licences', trivy.error) : looked('licences', trivy.licences),
  ];
}

// ---- Quality ----------------------------------------------------------------------------------

/** How to run a project's own ESLint, by its lock file. Install scripts stay off. */
export function eslintCommands(files, manifest) {
  const lint = ['eslint', '.', '--ignore-pattern', '.securecheck/**', '--format', 'json', '--output-file'];
  if (files.includes('pnpm-lock.yaml')) {
    const pnpm = /^pnpm@[\d.]+/.exec(manifest.packageManager ?? '')?.[0] ?? 'pnpm@10';
    return { install: ['npx', '--yes', pnpm, 'install', '--frozen-lockfile', '--ignore-scripts'], lint: ['npx', '--yes', pnpm, 'exec', ...lint] };
  }
  if (files.includes('yarn.lock')) {
    return { install: ['npx', '--yes', 'yarn', 'install', '--frozen-lockfile', '--ignore-scripts'], lint: ['npx', '--no-install', ...lint] };
  }
  const install = files.includes('package-lock.json') ? ['npm', 'ci'] : ['npm', 'install'];
  return { install: [...install, '--ignore-scripts', '--no-audit', '--no-fund'], lint: ['npx', '--no-install', ...lint] };
}

async function eslint(ctx) {
  const config = ctx.files.some((f) => /^(\.eslintrc(\.\w+)?|eslint\.config\.[cm]?[jt]s)$/.test(f));
  if (!config || !ctx.files.includes('package.json')) return [skipped('eslint', 'no ESLint settings in the root')];
  const { install, lint } = eslintCommands(ctx.files, JSON.parse(text(ctx, 'package.json')));
  await scanner(ctx, install[0], install.slice(1), { minutes: 8 });
  // 1 means it found something, 2 means it crashed.
  await scanner(ctx, lint[0], [...lint.slice(1), join(ctx.reports, 'eslint.json')], { minutes: 8, ok: [0, 1] });
  return [counted('eslint', parse.parseEslint(readReport(ctx, 'eslint.json')))];
}

async function ruff(ctx) {
  if (!ctx.files.some((f) => f.endsWith('.py'))) return [skipped('ruff', 'no Python')];
  const lint = JSON.parse((await scanner(ctx, 'ruff', ['check', '--no-cache', '--output-format', 'json', '--exit-zero', '.'])).stdout);
  const format = parse.parseRuffFormat(await scanner(ctx, 'ruff', ['format', '--no-cache', '--check', '.'], { ok: [0, 1] }));
  return [counted('ruff', lint.length + format, { note: `${lint.length} lint, ${format} files to format` })];
}

/** The outermost folders holding a file of that name: a workspace, not each member of it. */
export function outermost(files, name) {
  const dirs = files.filter((f) => f === name || f.endsWith(`/${name}`)).map((f) => f.slice(0, -name.length).replace(/\/$/, ''));
  return dirs.filter((d) => !dirs.some((other) => other !== d && (other === '' || d.startsWith(`${other}/`))));
}

// Crates that link against a system library, and the packages that bring it on Ubuntu.
const LINUX_LIBRARIES = {
  'webkit2gtk-sys': ['libwebkit2gtk-4.1-dev', 'librsvg2-dev', 'libayatana-appindicator3-dev', 'libxdo-dev'],
  'alsa-sys': ['libasound2-dev'],
  'libdbus-sys': ['libdbus-1-dev'],
  'libudev-sys': ['libudev-dev'],
  'openssl-sys': ['libssl-dev'],
  'pipewire-sys': ['libpipewire-0.3-dev', 'libclang-dev'],
  'gbm-sys': ['libgbm-dev'],
  'wayland-sys': ['libwayland-dev'],
};

export function linuxLibraries(lock) {
  return [...new Set(Object.entries(LINUX_LIBRARIES).filter(([crate]) => lock.includes(`name = "${crate}"`)).flatMap(([, libs]) => libs))];
}

/** Tauri refuses to compile while the built web page is missing, so it gets an empty one. */
function placeholderPage(ctx, dir) {
  try {
    const { build } = JSON.parse(text(ctx, join(dir, 'tauri.conf.json')));
    if (typeof build?.frontendDist !== 'string' || /^https?:/.test(build.frontendDist)) return null;
    const page = resolve(ctx.root, dir, build.frontendDist);
    if (existsSync(page)) return null;
    mkdirSync(page, { recursive: true });
    writeFileSync(join(page, 'index.html'), '');
    return page;
  } catch {
    return null;
  }
}

async function rust(ctx) {
  const dirs = outermost(ctx.files, 'Cargo.toml');
  if (!dirs.length) return [skipped('rust', 'no Rust')];
  let lints = 0;
  let unformatted = 0;
  for (const dir of dirs) {
    const cwd = join(ctx.root, dir);
    const tidy = await ctx.run('cargo', ['fmt', '--all', '--check'], { cwd });
    if (tidy.failed) throw new Error(tidy.failed);
    unformatted += parse.parseCargoFmt(tidy);

    const lock = text(ctx, join(dir, 'Cargo.lock'));
    const libraries = linuxLibraries(lock);
    if (libraries.length) {
      await scanner(ctx, 'sudo', ['apt-get', 'update', '-qq']);
      await scanner(ctx, 'sudo', ['apt-get', 'install', '-y', '-qq', '--no-install-recommends', ...libraries], { env: { DEBIAN_FRONTEND: 'noninteractive' } });
    }
    const page = placeholderPage(ctx, dir);
    const done = await ctx.run('cargo', ['clippy', '--workspace', '--all-targets', '--keep-going', '--message-format', 'json', ...(lock ? ['--locked'] : [])],
      { cwd, minutes: 15, env: { CARGO_TARGET_DIR: join(ctx.work, 'cargo') } });
    if (page) rmSync(page, { recursive: true, force: true });
    if (done.failed) throw new Error(done.failed);
    const { count, broken } = parse.parseClippy(done);
    if (broken) throw new Error(`it does not build on Linux: ${broken}`);
    lints += count;
  }
  return [counted('rust', lints + unformatted, { note: `${lints} lints, ${unformatted} files to format` })];
}

async function csharp(ctx) {
  if (!ctx.files.some((f) => f.endsWith('.cs'))) return [skipped('csharp', 'no C#')];
  // The folder form reads the files as they are. It needs no restore, so a project that only builds on
  // Windows is no problem, and it runs from elsewhere so a pinned SDK version does not stop it.
  await scanner(ctx, 'dotnet', ['format', 'whitespace', ctx.root, '--folder', '--verify-no-changes',
    '--report', join(ctx.reports, 'dotnet-format.json')], { cwd: ctx.work, ok: [0, 2], env: { DOTNET_NOLOGO: '1', DOTNET_CLI_TELEMETRY_OPTOUT: '1' } });
  return [counted('csharp', parse.parseDotnetFormat(readReport(ctx, 'dotnet-format.json')), { note: 'files to format' })];
}

const SOURCE_FILE = /\.(c|cc|cpp|cxx|h|hpp|cs|java|kt|js|jsx|mjs|cjs|ts|tsx|vue|py|rb|php|go|rs|swift|scala|lua)$/;

async function complexity(ctx) {
  const files = ctx.files.filter((f) => SOURCE_FILE.test(f) && !parse.isGeneratedPath(f));
  if (!files.length) return [skipped('complexity', 'no source files')];
  const list = join(ctx.work, 'source-files.txt');
  writeFileSync(list, `${files.join('\n')}\n`);
  const { stdout } = await scanner(ctx, 'lizard', ['-C', String(COMPLEX), '-w', '-i', '-1', '-f', list]);
  const found = parse.parseLizard(stdout);
  const top = found.slice(0, 10).map((f) => ({ check: 'complexity', severity: 'low', rule: `${f.ccn} paths`, text: f.name, file: f.file, line: f.line }));
  return [counted('complexity', found.length, { note: `functions with more than ${COMPLEX} paths`, findings: top })];
}

async function duplicates(ctx) {
  if (!ctx.files.some((f) => SOURCE_FILE.test(f) && !parse.isGeneratedPath(f))) return [skipped('duplicates', 'no source files')];
  const ignore = ['.securecheck', '.cache', 'node_modules', 'dist', 'build', 'target', 'bin', 'obj', 'vendor', 'coverage'].map((d) => `**/${d}/**`);
  const out = join(ctx.work, 'jscpd');
  await scanner(ctx, 'jscpd', ['--silent', '--min-tokens', '70', '--reporters', 'json', '--output', out,
    '--ignore', [...ignore, '**/*.lock', '**/*.min.*', '**/*.svg'].join(','), '.']);
  const { blocks, lines } = parse.parseJscpd(JSON.parse(readFileSync(join(out, 'jscpd-report.json'), 'utf8')));
  return [counted('duplicates', blocks, { note: `${lines} lines` })];
}

/** Lines a diff adds that hold an em dash, written here by its number so this file has none. */
export function emDashes(diff) {
  const found = [];
  let file = '';
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ ')) file = line.slice(4).replace(/^b\//, '');
    else if (line.startsWith('+') && line.includes('\u2014')) found.push(file);
  }
  return found;
}

async function style(ctx) {
  if (!ctx.style) return [];
  const { base } = changeRange(ctx, ctx.git);
  const found = emDashes(ctx.git('diff', '--unified=0', base, 'HEAD', '--', '.', ':!*.lock', ':!*.svg', ':!*.min.*', ':!**/vendor/**', ':!**/dist/**'));
  return [counted('style', found.length, { note: [...new Set(found)].slice(0, 5).join(', ') })];
}

// ---- All of it --------------------------------------------------------------------------------

/** What each step answers for, so a step that breaks is reported as blind for exactly those. */
const STEPS = [
  { ids: ['keys'], run: keys },
  { ids: ['packages', 'licences'], run: packages },
  { ids: ['code'], run: code },
  { ids: ['eslint'], run: eslint },
  { ids: ['ruff'], run: ruff },
  { ids: ['csharp'], run: csharp },
  { ids: ['complexity'], run: complexity },
  { ids: ['duplicates'], run: duplicates },
  { ids: ['style'], run: style },
  { ids: ['rust'], run: rust },
];

export async function runStep(ctx, step) {
  const started = Date.now();
  const results = await step.run(ctx).catch((err) => step.ids.map((id) => blind(id, err.message)));
  const seconds = Math.round((Date.now() - started) / 1000);
  for (const r of results) {
    r.seconds = seconds;
    const said = { clean: 'nothing found', found: `${r.count} found`, blind: `could not look: ${r.why}`, skipped: `skipped, ${r.why}` }[r.state];
    ctx.log(`${r.name}: ${said}${r.note ? ` (${r.note})` : ''}, ${seconds} s`);
  }
  return results;
}

/** Semgrep and Clippy keep every core busy, so they take turns while the light checks run beside them. */
export async function runAll(ctx, steps = STEPS) {
  const heavy = steps.filter((s) => s.ids.includes('code') || s.ids.includes('rust'));
  const light = steps.filter((s) => !heavy.includes(s));
  const lane = async (list) => {
    const done = [];
    for (const step of list) done.push(...(await runStep(ctx, step)));
    return done;
  };
  const results = (await Promise.all([lane(heavy), lane(light)])).flat();
  // Two scanners look at settings. It is only blind when neither of them could look.
  const sources = [results.find((r) => r.id === 'code'), results.find((r) => r.id === 'licences')].filter(Boolean);
  if (sources.length) {
    const lost = sources.filter((r) => r.state === 'blind');
    results.push(lost.length === sources.length
      ? blind('settings', lost[0].why)
      : looked('settings', ctx.settings, { note: lost.length ? `only in part: ${lost[0].why}` : '' }));
  }
  const order = Object.keys(CHECKS);
  return results.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
}

function markNew(results, ctx) {
  try {
    const { base, label } = changeRange(ctx, ctx.git);
    const commits = newCommits(base, ctx.git);
    for (const r of results.filter((x) => x.id === 'code' || x.id === 'settings')) {
      for (const f of r.findings.slice(0, 300)) f.isNew = isNewLine(f, commits, ctx.git);
    }
    return label;
  } catch {
    return '';
  }
}

/** Public or private decides what the report may say. The answer is null when nobody knows. */
export async function visibility(payload, { repo, github: gh }) {
  if (typeof payload.repository?.private === 'boolean') return !payload.repository.private;
  const { private: hidden } = await gh.get(`/repos/${repo}`).catch(() => ({}));
  return typeof hidden === 'boolean' ? !hidden : null;
}

async function main() {
  const env = process.env;
  const { REPORTS: reports, WORK: work } = env;
  mkdirSync(reports, { recursive: true });
  mkdirSync(work, { recursive: true });
  const root = env.GITHUB_WORKSPACE;
  const git = gitIn(root);
  const payload = readEvent();
  const repo = env.GITHUB_REPOSITORY;
  const ctx = {
    root, reports, work, git, run, repo,
    owner: repo.split('/')[0],
    event: env.GITHUB_EVENT_NAME,
    baseRef: env.GITHUB_BASE_REF,
    before: payload.before,
    style: env.STYLE_CHECK === 'true',
    token: env.ALERTS_TOKEN,
    github: github({ token: env.ALERTS_TOKEN, api: env.GITHUB_API_URL }),
    files: git('ls-files', '-z').split('\0').filter(Boolean),
    tools: installAll(SOURCE, join(work, 'tools')),
    settings: [],
    log: console.log,
  };
  const isPublic = await visibility(payload, ctx);
  const checks = await runAll(ctx);
  const results = {
    version: 2,
    repo,
    isPublic,
    sha: git('rev-parse', 'HEAD').trim(),
    event: ctx.event,
    full: isFullRun(ctx.event),
    since: markNew(checks, ctx),
    at: new Date().toISOString(),
    checks,
  };
  writeFileSync(join(work, 'results.json'), JSON.stringify(results));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) await main();
