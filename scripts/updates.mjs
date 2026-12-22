// Merges the small updates Dependabot proposes, after checking that each one is what it says it is,
// and lists the others with the reason. Nothing from a pull request is run here, only read.
//
//   merged  it is in
//   ready   it would have been merged, but this was a trial run
//   waits   it solves itself: a version that is too new, tests that are still running
//   yours   somebody has to look
//   broken  it could not be checked, so it was left alone
import { appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { added, isLock, readLock, registry } from './locks.mjs';
import { isGeneratedPath, isSidePath } from './parse.mjs';
import { compareVersions, stepSize } from './versions.mjs';
import { each, github } from './web.mjs';

const BOT = 'dependabot[bot]';
const DAY = 24 * 60 * 60 * 1000;
// Most malicious releases are found and taken down within days.
const MIN_AGE = 7;
// Tests that ran longer ago say too little about the main branch of today.
const MAX_TEST_AGE = 14;
const MANIFEST = /(^|\/)(package\.json|pnpm-workspace\.yaml|Cargo\.toml)$/;

const yours = (why) => ({ outcome: 'yours', why });
const waits = (why) => ({ outcome: 'waits', why });
const list = (all) => {
  const items = [...new Set(all)];
  return items.length > 3 ? `${items.slice(0, 3).join(', ')} and ${items.length - 3} more` : items.join(', ');
};
const label = (p) => `${p.name} ${p.version}`;
const day = (time) => new Date(time).toISOString().slice(0, 10);

// ---- What the update says it is ---------------------------------------------------------------

const SIZES = ['none', 'patch', 'minor', 'major', 'unknown'];
const biggest = (sizes) => SIZES[Math.max(...sizes.map((s) => SIZES.indexOf(s)))];

/** Below 1.0.0 every part counts one place higher, see stepSize. */
function sizeOf(type, to) {
  if (type === 'minor' && /^0\./.test(to)) return 'major';
  if (type === 'patch' && /^0\.0\./.test(to)) return 'major';
  return type;
}

/**
 * The packages an update names, and how big each step is, from the text GitHub signed. An update that
 * fixes a security hole does not say the size, so there it is worked out from the two versions.
 */
export function updatesOf(message) {
  const parts = message.replace(/\r\n/g, '\n').split(/^updated-dependencies:$/m);
  // Written once, at the end. Anything else is not Dependabot's own text.
  if (parts.length !== 2) return [];
  const [words, block] = parts;
  return block.split(/^\.\.\.$/m)[0].split(/^- dependency-name: */m).slice(1).map((entry) => {
    const bare = (value = '') => value.trim().replace(/^(["'])(.*)\1$/, '$2');
    const field = (key) => bare(new RegExp(`^  ${key}:(.*)$`, 'm').exec(entry)?.[1]);
    const name = bare(entry.split('\n')[0]);
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const steps = [...words.matchAll(new RegExp(`(?:^|[\\s\`[])${escaped}(?:\`|\\]\\([^)\\s]*\\))? from (\\S+) to (\\S+?)\\.?(?=\\s|$)`, 'g'))];
    const type = /semver-(patch|minor|major)$/.exec(field('update-type'))?.[1];
    const to = field('dependency-version');
    // Fixing one package can make another one unnecessary. That one is named without a version.
    const gone = !to && new RegExp(`^Removes \`?\\[?${escaped}\\b`, 'm').test(words);
    const sizes = steps.map(([, from, next]) => stepSize(from, next));
    if (type) sizes.push(sizeOf(type, to));
    return { name, from: steps[0]?.[1] ?? '', to, size: gone ? 'none' : sizes.length ? biggest(sizes) : 'unknown', security: !type };
  });
}

// ---- Tests ------------------------------------------------------------------------------------

/** Why the tests do not clear it, or null when they do. */
export function testsProblem({ run, jobs, wanted, now }) {
  if (!run) return yours('its tests never ran');
  if (run.status !== 'completed') return waits('its tests are still running');
  const fine = (x) => ['success', 'skipped', 'neutral'].includes(x.conclusion);
  const red = jobs.filter((j) => !fine(j));
  if (red.length || !fine(run)) return yours(`its tests failed${red.length ? ` (${list(red.map((j) => j.name))})` : ''}`);
  // A job that was skipped looks as green as one that passed, so it is asked for by name, or none may be.
  // One that runs several times ("test (22)", "test (24)") goes by its plain name.
  const passed = (name) => {
    const mine = jobs.filter((j) => j.name === name || j.name.startsWith(`${name} (`));
    return mine.length > 0 && mine.every((j) => j.conclusion === 'success');
  };
  const idle = wanted.length
    ? wanted.filter((name) => !passed(name))
    : jobs.filter((j) => j.conclusion !== 'success').map((j) => j.name);
  if (idle.length || !jobs.length) return yours(`not every test ran${idle.length ? ` (${list(idle)})` : ''}`);
  const days = Math.floor((now - Date.parse(run.created_at)) / DAY);
  if (days > MAX_TEST_AGE) return yours(`its tests ran ${days} days ago, comment "@dependabot rebase" on it for new ones`);
  return null;
}

// ---- What comes in ----------------------------------------------------------------------------

/** Why the versions that come in are not to be trusted yet, or null when they are fine. */
export async function versionsProblem(incoming, { registry: reg, now }) {
  const outside = incoming.filter((p) => p.outside);
  if (outside.length) return yours(`${list(outside.map(label))} does not come from the usual registry`);
  const reported = await reg.malicious(incoming);
  if (reported.length) return yours(`${list(reported.map(label))} is reported as malicious`);
  const facts = await each(incoming, async (p) => ({
    ...p, ...(await reg.facts(p)), had: await Promise.all(p.had.map(async (old) => ({ ...old, ...(await reg.facts(old)) }))),
  }));
  const withdrawn = facts.find((p) => p.withdrawn);
  if (withdrawn) return yours(`${label(withdrawn)} ${withdrawn.withdrawn}`);
  const back = facts.filter((p) => p.takenBack);
  if (back.length) return yours(`the makers of ${list(back.map(label))} advise against using it`);
  const holed = await reg.newHoles(incoming);
  if (holed.length) return yours(`${list(holed.map((p) => `${label(p)} (${p.hole})`))} has a known hole`);
  // A script the project ran before is no news.
  const news = (key) => facts.filter((p) => p[key] && !p.had.some((old) => old[key]));
  const scripts = [...news('script'), ...news('packedScript')];
  if (scripts.length) return yours(`${list(scripts.map(label))} brings a script that runs when it is installed`);
  const undated = facts.find((p) => !p.published);
  if (undated) return yours(`nobody says when ${label(undated)} came out`);
  const newest = facts.sort((a, b) => Date.parse(b.published) - Date.parse(a.published))[0];
  const from = newest && Date.parse(newest.published) + MIN_AGE * DAY;
  if (from > now) return waits(`${label(newest)} came out on ${day(newest.published)}, it can go in from ${day(from)}`);
  return null;
}

// ---- One pull request -------------------------------------------------------------------------

const encode = (path) => path.split('/').map(encodeURIComponent).join('/');

/** Everything that decides about one pull request, cheapest first. */
export async function judge(pr, ctx) {
  const { gh, repo, base, now } = ctx;
  const head = pr.head.sha;
  const [commits, files] = await Promise.all([
    gh.get(`/repos/${repo}/pulls/${pr.number}/commits?per_page=2`),
    gh.all(`/repos/${repo}/pulls/${pr.number}/files?per_page=100`),
  ]);
  const [commit] = commits;
  const real = commits.length === 1 && commit.sha === head && commit.author?.login === BOT
    && commit.committer?.login === 'web-flow' && commit.commit.verification?.verified === true;
  if (!real) return yours('it holds something that is not from Dependabot');

  const updates = updatesOf(commit.commit.message);
  if (!updates.length) return yours('it does not say what it updates');
  const big = updates.filter((u) => u.size === 'major');
  if (big.length) return yours(`big step: ${list(big.map((u) => `${u.name} ${u.from ? `${u.from} to ` : ''}${u.to}`))}`);
  const unclear = updates.filter((u) => u.size === 'unknown');
  if (unclear.length) return yours(`it does not say how big the step is for ${list(unclear.map((u) => u.name))}`);

  const strange = files.find((f) => !isLock(f.filename) && !MANIFEST.test(f.filename));
  if (strange) return yours(`it changes ${strange.filename}, and only npm and Cargo files are checked here`);
  const locks = files.filter((f) => isLock(f.filename));
  if (!locks.length) return yours('it changes no lock file, so nobody can tell what comes in');
  if (locks.some((f) => f.status !== 'modified')) return yours('it adds or removes a whole lock file');

  const runs = await gh.get(`/repos/${repo}/actions/workflows/${encodeURIComponent(ctx.tests)}/runs?event=pull_request&head_sha=${head}&per_page=1`);
  const run = runs.workflow_runs[0];
  const jobs = run ? await gh.get(`/repos/${repo}/actions/runs/${run.id}/jobs?filter=latest&per_page=100`) : { jobs: [] };
  const untested = testsProblem({ run, jobs: jobs.jobs, wanted: ctx.jobs, now });
  if (untested) return untested;

  const { merge_base_commit: start } = await gh.get(`/repos/${repo}/compare/${encodeURIComponent(base)}...${head}?per_page=1`);
  const pinned = await each(locks, async ({ filename }) => {
    const [before, after] = await Promise.all([start.sha, head].map((ref) => gh.file(`/repos/${repo}/contents/${encode(filename)}?ref=${ref}`)));
    return { filename, before: readLock(filename, before), after: readLock(filename, after) };
  });
  // Nothing new in a file that could not be read is not the same as nothing new.
  const unread = pinned.find((l) => !l.before.size || !l.after.size);
  if (unread) return yours(`${unread.filename} is written in a form that is not known here`);
  // The lock file can be ahead of the text: pnpm takes the newest version the range allows. That is fine,
  // since what is in the lock file is what gets checked, but not when it is a bigger step than it says.
  const holds = (u) => pinned.some((l) => [...l.after.values()].some((p) => p.name === u.name && compareVersions(p.version, u.to) >= 0 && stepSize(u.to, p.version) !== 'major'));
  const missing = updates.find((u) => u.to && !holds(u));
  if (missing) return yours(`it says it brings ${missing.name} ${missing.to}, but no lock file it changes holds that`);
  const doubtful = await versionsProblem(pinned.flatMap((l) => added(l.before, l.after)), ctx);
  if (doubtful) return doubtful;

  return { outcome: 'ready', why: '', locks: locks.map((f) => f.filename), security: updates.some((u) => u.security) };
}

/** GitHub works out in the background whether something can be merged, so the first answer can be empty. */
async function mergeable(number, { gh, repo, wait = 3000 }) {
  for (let i = 0; i < 6; i++) {
    const pr = await gh.get(`/repos/${repo}/pulls/${number}`);
    if (pr.state !== 'open' || pr.mergeable !== null) return pr;
    await new Promise((resolve) => setTimeout(resolve, wait));
  }
  return { mergeable: null };
}

/** "chore: bump x from 1 to 2" becomes "(chore) bump x from 1 to 2 (#12)". */
export function commitTitle({ title, number }) {
  const text = title.replace(/^\w+(\([^)]*\))?: */, '');
  return `(chore) ${text[0].toLowerCase()}${text.slice(1)} (#${number})`;
}

/**
 * Deletes the branch of an update that went in. GitHub does that after a person merged but not after a
 * job did, and Dependabot only does it most of the time.
 */
async function deleteBranch({ branch, head }, { gh, repo }) {
  try {
    const { object } = await gh.get(`/repos/${repo}/git/ref/heads/${encode(branch)}`);
    // What was pushed to it since then is nowhere else, so in that case it stays.
    if (object.sha === head) await gh.delete(`/repos/${repo}/git/refs/heads/${encode(branch)}`);
    return '';
  } catch (err) {
    // Somebody else can have been quicker.
    return err.status === 404 || /does not exist/.test(err.message) ? '' : `its branch could not be deleted (${err.message})`;
  }
}

async function merge(item, ctx, { method, trial }) {
  const pr = await mergeable(item.number, ctx);
  if (pr.mergeable === null) return waits('GitHub does not say yet whether it can be merged');
  if (!pr.mergeable) return yours('it no longer fits on the main branch, comment "@dependabot rebase" on it');
  if (trial) return { outcome: 'ready', why: '' };
  try {
    // The commit that was checked, and no other: when the branch moved in the meantime this fails.
    await ctx.gh.put(`/repos/${ctx.repo}/pulls/${item.number}/merge`, { merge_method: method, sha: item.head, commit_title: commitTitle(item), commit_message: '' });
  } catch (err) {
    // An error can also come back after it went in, so what counts is whether it is in.
    const after = await ctx.gh.get(`/repos/${ctx.repo}/pulls/${item.number}`).catch(() => ({}));
    if (!after.merged) return yours(`GitHub would not merge it (${err.message})`);
  }
  return { outcome: 'merged', why: await deleteBranch(item, ctx) };
}

// ---- All of them ------------------------------------------------------------------------------

export async function run(ctx) {
  const { gh, repo } = ctx;
  const about = await gh.get(`/repos/${repo}`);
  await gh.get(`/repos/${repo}/actions/workflows/${encodeURIComponent(ctx.tests)}`).catch((err) => {
    throw err.status === 404 ? new Error(`There is no workflow file "${ctx.tests}" here. Name the one that tests a pull request with the input "tests".`) : err;
  });
  const base = about.default_branch;
  // Started from another branch, the rules in that file are not the ones that were agreed on.
  const trial = ctx.trial || ctx.ref !== `refs/heads/${base}`;
  const method = about.allow_squash_merge === false ? (about.allow_merge_commit === false ? 'rebase' : 'merge') : 'squash';
  const open = await gh.all(`/repos/${repo}/pulls?state=open&base=${encodeURIComponent(base)}&sort=created&direction=asc&per_page=100`);
  const items = [];
  for (const pr of open) {
    if (pr.user?.login !== BOT || pr.head.repo?.id !== pr.base.repo.id || !pr.head.ref.startsWith('dependabot/')) continue;
    const verdict = await judge(pr, { ...ctx, base }).catch((err) => ({ outcome: 'broken', why: err.message }));
    items.push({ number: pr.number, title: pr.title, url: pr.html_url, branch: pr.head.ref, head: pr.head.sha, ...verdict });
  }

  // Two updates of one lock file were never tested together. Security first, then the oldest.
  const taken = new Map();
  for (const item of items.filter((i) => i.outcome === 'ready').sort((a, b) => b.security - a.security)) {
    const other = item.locks.map((l) => taken.get(l)).find(Boolean);
    if (other) Object.assign(item, waits(`#${other} changes the same lock file and goes first`));
    else Object.assign(item, await merge(item, ctx, { method, trial }));
    if (['merged', 'ready'].includes(item.outcome)) for (const l of item.locks) taken.set(l, item.number);
  }
  return { base, items };
}

// ---- Bigger jumps -----------------------------------------------------------------------------

/** The packages a project asks for itself, with the version it asks for. */
export function directPackages(path, text) {
  const found = [];
  const add = (kind, name, range) => {
    const version = /^[\s^~>=v]*(\d+(?:\.\d+){0,2}(?:-[\w.]+)?)\s*$/.exec(range ?? '')?.[1];
    if (version) found.push({ kind, name, version });
  };
  if (path.endsWith('package.json')) {
    const { dependencies, devDependencies, optionalDependencies } = JSON.parse(text);
    for (const [name, range] of Object.entries({ ...dependencies, ...devDependencies, ...optionalDependencies })) {
      const [, other, version] = /^npm:(.+)@([^@]+)$/.exec(range) ?? [];
      add('npm', other ?? name, version ?? range);
    }
    return found;
  }
  for (const part of text.replace(/\r\n/g, '\n').split(/^\[/m).slice(1)) {
    const header = part.slice(0, part.indexOf(']\n'));
    const [, single] = /(?:^|\.)(?:dev-|build-)?dependencies(?:\.([\w-]+))?$/.exec(header) ?? [null, null];
    if (single === null) continue;
    const inside = (body, name) => add('crate', /\bpackage\s*=\s*"([^"]+)"/.exec(body)?.[1] ?? name, /\bversion\s*=\s*"([^"]+)"/.exec(body)?.[1]);
    if (single) inside(part, single);
    else {
      for (const [, name, plain, table] of part.matchAll(/^([\w-]+)\s*=\s*(?:"([^"]+)"|\{([^}]*)\})/gm)) {
        if (plain) add('crate', name, plain);
        else inside(table, name);
      }
    }
  }
  return found;
}

/** Newer versions that are a big step away. Dependabot is told not to propose those. */
export async function biggerJumps({ gh, repo, registry: reg }, base) {
  const { tree } = await gh.get(`/repos/${repo}/git/trees/${encodeURIComponent(base)}?recursive=1`);
  const paths = tree.map((f) => f.path).filter((p) => /(^|\/)(package\.json|Cargo\.toml)$/.test(p) && !isGeneratedPath(p) && !isSidePath(p));
  const here = new Map();
  for (const p of (await each(paths, async (path) => directPackages(path, await gh.file(`/repos/${repo}/contents/${encode(path)}?ref=${encodeURIComponent(base)}`)))).flat()) {
    const key = `${p.kind} ${p.name}`;
    if (!here.has(key) || compareVersions(p.version, here.get(key).version) < 0) here.set(key, p);
  }
  const jumps = await each([...here.values()], async (p) => {
    const latest = await reg.latest(p).catch(() => null);
    return latest && compareVersions(latest, p.version) > 0 && stepSize(p.version, latest) === 'major' ? { ...p, latest } : null;
  });
  return jumps.filter(Boolean).sort((a, b) => a.name.localeCompare(b.name));
}

// ---- Telling it -------------------------------------------------------------------------------

const plain = (s) => String(s).replace(/[\\`*_~|<>[\]]/g, (c) => `&#${c.charCodeAt(0)};`).replace(/\s+/g, ' ');
const SAID = { merged: 'Merged', ready: 'Would be merged', waits: 'Waits', yours: '**Needs you**', broken: '**Could not be checked**' };

export function summaryPage(items, jumps) {
  const count = (outcome) => items.filter((i) => i.outcome === outcome).length;
  const need = count('yours') + count('broken');
  const parts = [`${count('merged')} merged`, need ? `${need} ${need === 1 ? 'needs' : 'need'} you` : 'nothing needs you'];
  const lines = [`## Updates: ${parts.join(', ')}`, ''];
  if (items.length) {
    lines.push('| Pull request | | Why |', '| --- | --- | --- |');
    for (const i of items) lines.push(`| [#${i.number}](${i.url}) ${plain(i.title)} | ${SAID[i.outcome]} | ${plain(i.why)} |`);
  } else lines.push('No open updates.');
  if (jumps.length) {
    lines.push('', '### Bigger jumps', '', 'Newer versions that can break things. Take them one at a time.', '', '| Package | Here | Newest |', '| --- | --- | --- |');
    for (const j of jumps) lines.push(`| ${plain(j.name)} | ${plain(j.version)} | ${plain(j.latest)} |`);
  }
  return `${lines.join('\n')}\n`;
}

async function main() {
  const env = process.env;
  const ctx = {
    gh: github({ token: env.GITHUB_TOKEN, api: env.GITHUB_API_URL }),
    registry: registry(),
    repo: env.GITHUB_REPOSITORY,
    tests: env.TESTS || 'ci.yml',
    jobs: (env.JOBS || '').split(',').map((j) => j.trim()).filter(Boolean),
    now: Date.now(),
    ref: env.GITHUB_REF,
    trial: env.TRIAL === 'true',
  };
  const { base, items } = await run(ctx);
  const jumps = await biggerJumps(ctx, base).catch((err) => (console.log(`::warning::The bigger jumps could not be listed: ${err.message}`), []));
  for (const i of items) console.log(`#${i.number} ${i.outcome}: ${i.title}${i.why ? ` (${i.why})` : ''}`);
  for (const j of jumps) console.log(`Bigger jump: ${j.name} ${j.version} to ${j.latest}`);
  if (!items.length) console.log('No open updates.');
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, summaryPage(items, jumps));
  if (items.some((i) => i.outcome === 'broken')) process.exitCode = 1;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  // Waited for, so a request that never gets an answer ends in an error and not in a quiet green run.
  await main().catch((err) => {
    console.log(`::error::${err.message.replace(/%/g, '%25').replace(/\r?\n/g, '%0A')}`);
    process.exitCode = 1;
  });
}
