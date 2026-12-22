// Runs every check and writes results.json. Each check ends in one of four states:
//
//   clean    it looked and found nothing
//   found    it looked and found something
//   blind    it could not look, and says why. Never counted as clean
//   skipped  there is nothing for it to look at here
//
// Security checks decide whether you hear from SecureCheck (see report.mjs). Quality checks are
// counted for the report and never raise the alarm.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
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
  throw new Error(`${name}: ${done.failed || parse.lastLine(done.stderr) || `it stopped with code ${done.code}`}`);
}

function readReport(ctx, file) {
  const path = join(ctx.reports, file);
  if (!existsSync(path)) throw new Error(`${file} was never written`);
  return JSON.parse(readFileSync(path, 'utf8'));
}

/** Keeps what a scanner printed, for the download. */
const keep = (ctx, file, said) => writeFileSync(join(ctx.reports, file), said);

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
  { name: 'Cargo', used: /(^|\/)Cargo\.toml$/, inside: /^\[(.*[.-])?dependencies/m, lock: /(^|\/)Cargo\.lock$/ },
  { name: 'Python', used: /(^|\/)(requirements[^/]*\.(txt|in)|pyproject\.toml|Pipfile)$/, inside: /^\s*[A-Za-z0-9][\w.-]*(\[.*\])?\s*([=<>~!]=|[<>;@#]|$)|dependencies|^\[(dev-)?packages\]/m, lock: /(^|\/)(requirements[^/]*\.txt|poetry\.lock|uv\.lock|Pipfile\.lock|pylock\.toml)$/ },
  { name: 'pub', used: /(^|\/)pubspec\.yaml$/, inside: /^dependencies:/m, lock: /(^|\/)pubspec\.lock$/ },
  { name: 'Go', used: /(^|\/)go\.mod$/, inside: /require/, lock: /(^|\/)go\.mod$/ },
];

const folder = (file) => file.slice(0, file.lastIndexOf('/') + 1);
const isRequirements = (file) => /(^|\/)requirements[^/]*\.txt$/.test(file);

/** A requirements.txt says what is installed only when it names the exact version of everything. */
function isExact(requirements) {
  const lines = requirements.split('\n').filter((l) => /^\s*[A-Za-z0-9]/.test(l));
  return lines.length > 0 && lines.every((l) => /^[^#;]*==/.test(l));
}

/**
 * Which package managers this repository uses, and where it does so without a lock file that was read. A
 * lock file counts for its own folder and the ones below it, a requirements.txt for itself and for what
 * it can be made from.
 */
export function packagesHere(files, read, wasRead = () => true) {
  const used = [];
  const unlocked = [];
  for (const m of MANAGERS) {
    const places = files.filter((f) => m.used.test(f) && !parse.isGeneratedPath(f) && !parse.isSidePath(f) && m.inside.test(read(f)));
    if (!places.length) continue;
    used.push(m.name);
    const locks = files.filter((f) => m.lock.test(f) && wasRead(f) && (!isRequirements(f) || isExact(read(f))));
    const covers = (lock, place) => folder(place).startsWith(folder(lock)) && (!isRequirements(lock) || lock === place || !isRequirements(place));
    const open = [...new Set(places.filter((p) => !locks.some((l) => covers(l, p))).map(folder))];
    if (open.length) unlocked.push(locks.length ? `${m.name} in ${open[0] || 'the root'}${open.length > 1 ? ` and ${open.length - 1} more` : ''}` : m.name);
  }
  return { used, unlocked };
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
export function packagesResult({ alerts, trivy, here: { used, unlocked } }) {
  const without = unlocked.join(' and ');
  if (alerts && !alerts.error) {
    return looked('packages', alerts.findings, { note: `GitHub's alert list${without && `. Without a lock file it knows only part of what is installed: ${without}`}` });
  }
  const missing = alerts && `GitHub's alert list is not readable (${alerts.error})`;
  if (trivy.error) return blind('packages', [trivy.error, missing].filter(Boolean).join('; '));
  if (!used.length && !trivy.lists.length) return skipped('packages', 'no packages');
  const unread = without && `no lock file that can be read for ${without}`;
  if (unread && missing) return blind('packages', `${unread}, and ${missing}`, { count: trivy.packages.length, findings: trivy.packages });
  const rest = unread && `${unread}, so only a scan of the default branch can check that`;
  if (!trivy.lists.length) return skipped('packages', rest);
  return looked('packages', trivy.packages, { note: `lock files, read with Trivy${rest && `. There is ${rest}`}` });
}

// Trivy looks for requirements.txt and package-lock.json. These are the same kinds of file under other names.
const ALSO_LOCKS = ['pip:requirements[^/]*\\.txt$', 'npm:npm-shrinkwrap\\.json$'].flatMap((p) => ['--file-patterns', p]);

async function packages(ctx) {
  const [alerts, trivy] = await Promise.all([
    ctx.event === 'pull_request' ? null : readAlerts(ctx),
    scanner(ctx, 'trivy', ['fs', '--quiet', '--format', 'json', '--output', join(ctx.reports, 'trivy.json'),
      '--scanners', 'vuln,misconfig,license', '--include-dev-deps', ...ALSO_LOCKS, '--skip-dirs', '.securecheck',
      '--cache-dir', join(ctx.work, 'trivy-cache'), '.'], { minutes: 8, tries: 2 })
      .then(() => parse.parseTrivy(readReport(ctx, 'trivy.json')))
      .catch((err) => ({ error: err.message, settings: [] })),
  ]);
  ctx.settings.push(...trivy.settings);
  // GitHub reads more kinds of lock file than Trivy, so there every one of them counts.
  const wasRead = alerts && !alerts.error ? undefined : (f) => trivy.lists?.includes(f);
  return [
    packagesResult({ alerts, trivy, here: packagesHere(ctx.files, (f) => text(ctx, f), wasRead) }),
    trivy.error ? blind('licences', trivy.error) : looked('licences', trivy.licences),
  ];
}

// ---- Quality ----------------------------------------------------------------------------------

// For a project that has a lock file of theirs but does not say which version it uses.
const PNPM = 'pnpm@10.34.10';
const YARN = 'yarn@1.22.22';

/** How to run a project's own ESLint, by its lock file. Install scripts stay off. */
export function eslintCommands(files, manifest) {
  const lint = ['eslint', '.', '--ignore-pattern', '.securecheck/**', '--format', 'json', '--output-file'];
  if (files.includes('pnpm-lock.yaml')) {
    const pnpm = /^pnpm@[\d.]+/.exec(manifest.packageManager ?? '')?.[0] ?? PNPM;
    return { install: ['npx', '--yes', pnpm, 'install', '--frozen-lockfile', '--ignore-scripts'], lint: ['npx', '--yes', pnpm, 'exec', ...lint] };
  }
  if (files.includes('yarn.lock')) {
    return { install: ['npx', '--yes', YARN, 'install', '--frozen-lockfile', '--ignore-scripts'], lint: ['npx', '--no-install', ...lint] };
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
  await scanner(ctx, lint[0], [...lint.slice(1), join(ctx.work, 'eslint.json')], { minutes: 8, ok: [0, 1] });
  // It copies whole source files into its report. The findings are enough.
  const files = readReport({ reports: ctx.work }, 'eslint.json');
  const count = parse.parseEslint(files);
  keep(ctx, 'eslint.json', JSON.stringify(files.filter((f) => f.messages.length).map(({ filePath, messages }) => ({ filePath, messages })), null, 1));
  return [counted('eslint', count)];
}

async function ruff(ctx) {
  if (!ctx.files.some((f) => f.endsWith('.py'))) return [skipped('ruff', 'no Python')];
  const { stdout } = await scanner(ctx, 'ruff', ['check', '--no-cache', '--output-format', 'json', '--exit-zero', '.']);
  const lint = JSON.parse(stdout);
  keep(ctx, 'ruff.json', stdout);
  const tidy = await scanner(ctx, 'ruff', ['format', '--no-cache', '--check', '.'], { ok: [0, 1] });
  const format = parse.parseRuffFormat(tidy);
  keep(ctx, 'ruff-format.txt', tidy.stdout);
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

// A Tauri app does not compile before its web page, helper programs and extra files are there. A lint
// needs none of them, so for this one command they are taken out of its settings.
const TAURI_CONFIG = JSON.stringify({ build: { frontendDist: null }, bundle: { externalBin: null, resources: null } });

async function rust(ctx) {
  const dirs = outermost(ctx.files, 'Cargo.toml');
  if (!dirs.length) return [skipped('rust', 'no Rust')];
  let lints = 0;
  let unformatted = 0;
  const said = [];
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
    const done = await ctx.run('cargo', ['clippy', '--workspace', '--all-targets', '--keep-going', '--message-format', 'json', ...(lock ? ['--locked'] : [])],
      { cwd, minutes: 15, env: { CARGO_TARGET_DIR: join(ctx.work, 'cargo'), TAURI_CONFIG } });
    if (done.failed) throw new Error(done.failed);
    const { count, broken, messages } = parse.parseClippy(done);
    if (broken) throw new Error(`it does not build on Linux: ${broken}`);
    lints += count;
    said.push(...messages, tidy.stdout);
  }
  keep(ctx, 'rust.txt', said.join('\n'));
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
  keep(ctx, 'complexity.txt', stdout);
  const top = found.slice(0, 10).map((f) => ({ check: 'complexity', severity: 'low', rule: `${f.ccn} paths`, text: f.name, file: f.file, line: f.line }));
  return [counted('complexity', found.length, { note: `functions with more than ${COMPLEX} paths`, findings: top })];
}

async function duplicates(ctx) {
  if (!ctx.files.some((f) => SOURCE_FILE.test(f) && !parse.isGeneratedPath(f))) return [skipped('duplicates', 'no source files')];
  const ignore = ['.securecheck', '.cache', 'node_modules', 'dist', 'build', 'target', 'bin', 'obj', 'vendor', 'coverage'].map((d) => `**/${d}/**`);
  await scanner(ctx, 'jscpd', ['--silent', '--min-tokens', '70', '--reporters', 'json', '--output', ctx.reports,
    '--ignore', [...ignore, '**/*.lock', '**/*.min.*', '**/*.svg'].join(','), '.']);
  const { blocks, lines } = parse.parseJscpd(readReport(ctx, 'jscpd-report.json'));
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
  const { base, error } = ctx.range;
  if (error) throw new Error(error);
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
    ctx.log(`${said(r)}, ${seconds} s`);
  }
  return results;
}

/** One line for the log. A line of its own could be read as a command by GitHub, and some of this text is a scanner's. */
export function said(r) {
  const words = { clean: 'nothing found', found: `${r.count} found`, blind: `could not look: ${r.why}`, skipped: `skipped, ${r.why}` }[r.state];
  return `${r.name}: ${words}${r.note ? ` (${r.note})` : ''}`.replace(/\s+/g, ' ');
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
  // Semgrep and Trivy both look at settings, each at files of its own. With one of them gone the list may
  // still hold something, but it is no longer the whole picture.
  const sources = results.filter((r) => r.id === 'code' || r.id === 'licences');
  if (sources.length) {
    const lost = sources.find((r) => r.state === 'blind');
    results.push(lost
      ? blind('settings', lost.why, { count: ctx.settings.length, findings: ctx.settings })
      : looked('settings', ctx.settings));
    ctx.log(said(results.at(-1)));
  }
  const order = Object.keys(CHECKS);
  return results.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
}

function markNew(results, { range, git }) {
  if (range.error) return;
  const commits = newCommits(range.base, git);
  for (const r of results.filter((x) => x.id === 'code' || x.id === 'settings')) {
    for (const f of r.findings.slice(0, 300)) f.isNew = isNewLine(f, commits, git);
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
    style: env.STYLE_CHECK === 'true',
    token: env.ALERTS_TOKEN,
    github: github({ token: env.ALERTS_TOKEN, api: env.GITHUB_API_URL }),
    files: git('ls-files', '-z').split('\0').filter(Boolean),
    tools: installAll(SOURCE, join(work, 'tools')),
    settings: [],
    log: console.log,
  };
  const isPublic = await visibility(payload, ctx);
  ctx.range = await changeRange({ ...ctx, ref: env.GITHUB_REF, baseRef: env.GITHUB_BASE_REF, before: payload.before }, git)
    .catch((err) => ({ error: `it is not clear what changed: ${parse.lastLine(err.message)}` }));
  const checks = await runAll(ctx);
  markNew(checks, ctx);
  const results = {
    version: 2,
    repo,
    isPublic,
    sha: git('rev-parse', 'HEAD').trim(),
    event: ctx.event,
    full: isFullRun(ctx.event),
    range: ctx.range,
    at: new Date().toISOString(),
    checks,
  };
  writeFileSync(join(work, 'results.json'), JSON.stringify(results));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) await main();
