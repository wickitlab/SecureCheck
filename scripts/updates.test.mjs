import assert from 'node:assert/strict';
import { test } from 'node:test';
import { biggerJumps, commitTitle, directPackages, run, summaryPage, updatesOf } from './updates.mjs';
import { github } from './web.mjs';

const NOW = Date.parse('2026-12-28T06:30:00Z');
const ago = (days) => new Date(NOW - days * 24 * 60 * 60 * 1000).toISOString();

const entry = (name, version, type) => `- dependency-name: ${name.startsWith('@') ? `"${name}"` : name}\n  dependency-version: ${version}\n  dependency-type: direct:production\n${type ? `  update-type: version-update:semver-${type}\n` : ''}`;
const message = (words, ...entries) => `chore: bump things\n\n${words}\n\n---\nupdated-dependencies:\n${entries.join('')}...\n\nSigned-off-by: dependabot[bot] <support@github.com>`;

// ---- What the update says it is ---------------------------------------------------------------

test('the size of a step comes from Dependabot, and is one higher below 1.0.0', () => {
  const sizes = (...args) => updatesOf(message('Bumps it.', entry(...args))).map((u) => u.size);
  assert.deepEqual([sizes('a', '1.2.3', 'patch'), sizes('a', '1.2.0', 'minor'), sizes('a', '2.0.0', 'major')], [['patch'], ['minor'], ['major']]);
  assert.deepEqual([sizes('a', '0.4.1', 'patch'), sizes('a', '0.5.0', 'minor'), sizes('a', '0.0.4', 'patch')], [['patch'], ['major'], ['major']]);
});

test('a security update names no size, so it comes from the two versions', () => {
  const words = 'Bumps [@vitest/mocker](https://github.com/vitest-dev/vitest/tree/HEAD/packages/mocker) to 4.1.12 and updates ancestor dependency [vitest](https://github.com/vitest-dev/vitest).\n\n\nUpdates `@vitest/mocker` from 4.1.11 to 4.1.12\n- [Commits](https://github.com/x)\n\nUpdates `vitest` from 4.1.11 to 5.0.0\n- [Commits](https://github.com/x)';
  const found = updatesOf(message(words, entry('@vitest/mocker', '4.1.12'), entry('vitest', '5.0.0')));
  assert.deepEqual(found.map((u) => [u.name, u.from, u.size, u.security]), [['@vitest/mocker', '4.1.11', 'patch', true], ['vitest', '4.1.11', 'major', true]]);
  assert.equal(updatesOf(message('Bumps [ws](https://github.com/x/ws) from 8.21.3 to 8.23.2.', entry('ws', '8.23.2')))[0].size, 'minor');
});

test('one name in two folders counts for its biggest step', () => {
  const words = 'Updates `a` from 1.0.0 to 2.1.0\n\nUpdates `a` from 2.0.0 to 2.1.0';
  assert.deepEqual(updatesOf(message(words, entry('a', '2.1.0', 'minor'))).map((u) => u.size), ['major']);
});

test('a package that falls away is fine, one without any size is not', () => {
  const [gone, unclear] = updatesOf(message('Removes `old`\n\nUpdates `b` to 2.0.0', entry('old', ''), entry('b', '2.0.0')));
  assert.deepEqual([gone.size, unclear.size], ['none', 'unknown']);
});

test('a name inside another name is not the same package', () => {
  const words = 'Updates `react-dom` from 18.0.0 to 19.0.0\n\nUpdates `react` from 19.0.0 to 19.0.1';
  assert.deepEqual(updatesOf(message(words, entry('react', '19.0.1'))).map((u) => u.size), ['patch']);
});

test('text that is not in the form Dependabot writes says nothing', () => {
  assert.deepEqual(updatesOf('chore: bump a from 1.0.0 to 1.0.1'), []);
  assert.deepEqual(updatesOf(`${message('x', entry('a', '1.0.1', 'patch'))}\n${message('x', entry('a', '1.0.1', 'patch'))}`), []);
});

// ---- The whole run, against a stand-in for GitHub ---------------------------------------------

const lock = (version, more = {}) => JSON.stringify({ packages: { '': {}, 'node_modules/a': { version, resolved: `https://registry.npmjs.org/a/-/a-${version}.tgz`, ...more } } });
const DEFAULTS = {
  user: 'dependabot[bot]', branch: 'dependabot/npm_and_yarn/a-1.0.1', fork: false, title: 'chore: bump a from 1.0.0 to 1.0.1',
  message: message('Bumps a from 1.0.0 to 1.0.1.', entry('a', '1.0.1', 'patch')), author: 'dependabot[bot]', committer: 'web-flow', verified: true,
  extra: 0, files: [['package.json'], ['package-lock.json']], before: lock('1.0.0'), after: lock('1.0.1'),
  test: { status: 'completed', conclusion: 'success', created_at: ago(2) }, jobs: [['test', 'success']], mergeable: [true], age: 30,
};

/** Runs the script against pull requests described by how they differ from a good one. */
async function decide(pulls, { ctx = {}, repo = {}, registry = {} } = {}) {
  const all = pulls.map((p, i) => ({ ...DEFAULTS, ...p, number: i + 1, sha: `head${i + 1}` }));
  const merges = [];
  const deleted = [];
  const looks = {};
  const pull = (p) => ({
    number: p.number, title: p.title, html_url: `https://github.com/o/r/pull/${p.number}`, state: 'open', user: { login: p.user },
    head: { sha: p.sha, ref: p.branch, repo: { id: p.fork ? 2 : 1 } }, base: { ref: 'main', repo: { id: 1 } },
  });
  const routes = [
    [/^\/repos\/o\/r$/, () => ({ default_branch: 'main', ...repo })],
    [/^\/repos\/o\/r\/pulls$/, () => all.map(pull)],
    [/\/pulls\/(\d+)$/, (p) => {
      looks[p.number] = (looks[p.number] ?? 0) + 1;
      return { ...pull(p), mergeable: p.mergeable[Math.min(looks[p.number], p.mergeable.length) - 1], merged: merges.some((m) => m.number === p.number) };
    }],
    [/\/pulls\/(\d+)\/commits$/, (p) => Array.from({ length: 1 + p.extra }, (_, i) => ({
      sha: i === p.extra ? p.sha : 'other', author: { login: p.author }, committer: { login: p.committer }, commit: { message: p.message, verification: { verified: p.verified } },
    }))],
    [/\/pulls\/(\d+)\/files$/, (p) => p.files.map(([filename, status = 'modified']) => ({ filename, status }))],
    [/\/actions\/workflows\/ci\.yml$/, () => ({ id: 1 })],
    [/\/actions\/workflows\/ci\.yml\/runs$/, (_, url) => {
      const p = all.find((x) => x.sha === url.searchParams.get('head_sha'));
      return { workflow_runs: p.test ? [{ id: p.number, ...p.test }] : [] };
    }],
    [/\/actions\/runs\/(\d+)\/jobs$/, (p) => ({ jobs: p.jobs.map(([name, conclusion]) => ({ name, conclusion })) })],
    [/\/compare\/main\.\.\.(\w+)$/, () => ({ merge_base_commit: { sha: 'base' } })],
    [/\/contents\//, (_, url) => ({ raw: url.searchParams.get('ref') })],
  ];
  const fetch = async (address, options) => {
    const url = new URL(address);
    const merge = options.method === 'PUT' && /\/pulls\/(\d+)\/merge$/.exec(url.pathname);
    if (merge) {
      const p = all[merge[1] - 1];
      if (p.refuse) return new Response(JSON.stringify({ message: p.refuse }), { status: 405 });
      merges.push({ number: p.number, ...JSON.parse(options.body) });
      return p.lost ? new Response('{}', { status: 502 }) : new Response('{"merged":true}');
    }
    const ref = /\/git\/(refs?)\/heads\/(.+)$/.exec(url.pathname);
    if (ref) {
      const p = all.find((x) => x.branch === ref[2]);
      if (p.gone) return new Response('{"message":"Not Found"}', { status: 404 });
      if (options.method === 'GET' && ref[1] === 'ref') return new Response(JSON.stringify({ object: { sha: p.moved ?? p.sha } }));
      if (options.method !== 'DELETE' || ref[1] !== 'refs') return new Response('{"message":"Bad Request"}', { status: 400 });
      deleted.push(merges.length ? p.branch : 'too early');
      return p.keep ? new Response(JSON.stringify({ message: p.keep[1] }), { status: p.keep[0] }) : new Response(null, { status: 204 });
    }
    for (const [pattern, answer] of routes) {
      const hit = pattern.exec(url.pathname);
      if (!hit) continue;
      const body = answer(all[Number(hit[1]) - 1], url);
      if (!body.raw) return new Response(JSON.stringify(body));
      const p = all.find((x) => x.sha === body.raw) ?? all[0];
      return new Response(body.raw === 'base' ? p.before : p.after);
    }
    return new Response('{"message":"Not Found"}', { status: 404 });
  };
  const reg = {
    malicious: async () => [],
    newHoles: async () => [],
    facts: async () => ({ published: ago(all[0].age), withdrawn: '' }),
    ...registry,
  };
  const { items } = await run({ gh: github({ token: 't', api: 'https://gh.test', fetch, wait: 1 }), registry: reg, repo: 'o/r', tests: 'ci.yml', jobs: [], now: NOW, ref: 'refs/heads/main', wait: 1, ...ctx });
  return { items, merges, deleted };
}

const one = async (pull, more) => {
  const { items, merges, deleted } = await decide([pull], more);
  return { ...items[0], merged: merges.length, deleted };
};

test('the lock file may be a small step ahead of the text', async () => {
  assert.equal((await one({ after: lock('1.4.0') })).outcome, 'merged');
});

test('a small update with green tests is merged, exactly the commit that was checked', async () => {
  const { items, merges } = await decide([{}]);
  assert.equal(items[0].outcome, 'merged');
  assert.deepEqual(merges, [{ number: 1, merge_method: 'squash', sha: 'head1', commit_title: '(chore) bump a from 1.0.0 to 1.0.1 (#1)', commit_message: '' }]);
});

test("anything that is not purely Dependabot's own is never merged", async () => {
  // These do not even show up: they are somebody's work, not updates.
  for (const pull of [{ user: 'someone' }, { fork: true }, { branch: 'feature/x' }]) {
    assert.deepEqual(await decide([pull]), { items: [], merges: [], deleted: [] });
  }
  for (const pull of [{ author: 'someone' }, { committer: 'someone' }, { verified: false }, { extra: 1 }]) {
    const { outcome, why, merged } = await one(pull);
    assert.deepEqual([outcome, merged], ['yours', 0], JSON.stringify(pull));
    assert.match(why, /not from Dependabot/);
  }
});

test('what somebody has to look at, and why', async () => {
  const cases = [
    [{ message: message('Bumps it.', entry('a', '2.0.0', 'major')) }, /big step: a 2\.0\.0/],
    [{ message: 'chore: bump a' }, /does not say what it updates/],
    [{ message: message('Bumps it.', entry('a', '1.0.1')) }, /how big the step is for a/],
    [{ files: [['.github/workflows/ci.yml']] }, /changes \.github\/workflows\/ci\.yml/],
    [{ files: [['package-lock.json'], ['scripts/x.js']] }, /changes scripts\/x\.js/],
    [{ files: [['App.csproj']] }, /only npm and Cargo/],
    [{ files: [['package.json']] }, /no lock file/],
    [{ files: [['package-lock.json', 'added']] }, /whole lock file/],
    [{ test: null }, /never ran/],
    [{ test: { ...DEFAULTS.test, conclusion: 'failure' }, jobs: [['test', 'failure']] }, /failed \(test\)/],
    [{ test: { ...DEFAULTS.test, conclusion: 'skipped' }, jobs: [['test', 'skipped']] }, /not every test ran \(test\)/],
    [{ jobs: [['test', 'success'], ['shell', 'skipped']] }, /not every test ran \(shell\)/],
    [{ jobs: [] }, /not every test ran/],
    [{ test: { ...DEFAULTS.test, created_at: ago(15) } }, /15 days ago/],
    [{ after: lock('1.0.1', { resolved: 'https://evil.test/a.tgz' }) }, /a 1\.0\.1 does not come from the usual registry/],
    [{ after: lock('2.0.0') }, /says it brings a 1\.0\.1, but no lock file/],
    [{ after: lock('1.0.0') }, /says it brings a 1\.0\.1, but no lock file/],
    [{ before: '{"lockfileVersion":1,"dependencies":{}}' }, /package-lock\.json is written in a form that is not known here/],
    [{ after: '{"lockfileVersion":4}' }, /package-lock\.json is written in a form that is not known here/],
    [{ mergeable: [false] }, /no longer fits/],
    [{ refuse: 'Base branch was modified' }, /would not merge it .*Base branch was modified/],
  ];
  for (const [pull, why] of cases) {
    const got = await one(pull);
    assert.deepEqual([got.outcome, got.merged], ['yours', 0], got.why);
    assert.match(got.why, why);
  }
});

test('what the registries say about the versions that come in', async () => {
  const facts = (answer) => ({ registry: { facts: async () => answer } });
  assert.match((await one({}, { registry: { malicious: async (p) => p } })).why, /a 1\.0\.1 is reported as malicious/);
  const holed = await one({}, { registry: { newHoles: async ([p]) => (p.had[0].version === '1.0.0' ? [{ ...p, hole: 'GHSA-1, high' }] : []) } });
  assert.deepEqual([holed.outcome, holed.merged, holed.why], ['yours', 0, 'a 1.0.1 (GHSA-1, high) has a known hole']);
  assert.match((await one({}, facts({ published: null, withdrawn: '' }))).why, /nobody says when/);
  assert.match((await one({}, facts({ published: null, withdrawn: 'is not on npm' }))).why, /a 1\.0\.1 is not on npm/);
  const young = await one({}, facts({ published: ago(6.9), withdrawn: '' }));
  assert.deepEqual([young.outcome, young.merged], ['waits', 0]);
  assert.match(young.why, /came out on 2026-12-21, it can go in from 2026-12-28/);
  assert.equal((await one({}, facts({ published: ago(7), withdrawn: '' }))).outcome, 'merged');
});

test('an install script counts when it is new, a release its makers took back always', async () => {
  const facts = (what, ...versions) => ({ registry: { facts: async ({ version }) => ({ published: ago(30), withdrawn: '', [what]: versions.includes(version) }) } });
  assert.match((await one({}, facts('script', '1.0.1'))).why, /^a 1\.0\.1 brings a script that runs when it is installed/);
  assert.equal((await one({}, facts('script', '1.0.0', '1.0.1'))).outcome, 'merged');
  for (const versions of [['1.0.1'], ['1.0.0', '1.0.1']]) assert.match((await one({}, facts('takenBack', ...versions))).why, /^the makers of a 1\.0\.1 advise against using it/);
  assert.equal((await one({}, facts('takenBack', '1.0.0'))).outcome, 'merged');
});

test('a script in a package that comes inside another one counts as well', async () => {
  const withInside = (version, inside, script) => {
    const { packages } = JSON.parse(lock(version));
    return JSON.stringify({ packages: { ...packages, 'node_modules/a/node_modules/b': { version: inside, inBundle: true, ...(script && { hasInstallScript: true }) } } });
  };
  assert.match((await one({ before: withInside('1.0.0', '2.0.0'), after: withInside('1.0.1', '2.0.0', true) })).why, /^b 2\.0\.0 brings a script that runs when it is installed/);
  assert.equal((await one({ before: withInside('1.0.0', '2.0.0', true), after: withInside('1.0.1', '2.0.1', true) })).outcome, 'merged');
});

test('a file name that does not exist stops the run and says how to name the right one', async () => {
  await assert.rejects(decide([{}], { ctx: { tests: 'tests.yml' } }), /^Error: There is no workflow file "tests\.yml" here\. Name the one that tests a pull request with the input "tests"\.$/);
});

test('a job that is skipped on purpose is fine when the ones that count are named', async () => {
  const jobs = [['test', 'success'], ['release', 'skipped']];
  assert.equal((await one({ jobs }, { ctx: { jobs: ['test'] } })).outcome, 'merged');
  assert.match((await one({ jobs }, { ctx: { jobs: ['test', 'release'] } })).why, /not every test ran \(release\)/);
  assert.match((await one({ jobs }, { ctx: { jobs: ['gone'] } })).why, /not every test ran \(gone\)/);
  const twice = (second) => one({ jobs: [['test (ubuntu, 22)', 'success'], ['test (ubuntu, 24)', second], ['tests', 'skipped']] }, { ctx: { jobs: ['test'] } });
  assert.equal((await twice('success')).outcome, 'merged');
  assert.match((await twice('skipped')).why, /not every test ran \(test\)/);
  assert.equal((await one({ jobs: [['test', 'success'], ['lint', 'failure']], test: { ...DEFAULTS.test, conclusion: 'failure' } }, { ctx: { jobs: ['test'] } })).outcome, 'yours');
});

test('tests that still run, and an answer GitHub has not worked out yet', async () => {
  assert.equal((await one({ test: { status: 'in_progress', conclusion: null, created_at: ago(0) } })).outcome, 'waits');
  assert.equal((await one({ mergeable: [null, null, true] })).outcome, 'merged');
  assert.equal((await one({ mergeable: [null] })).outcome, 'waits');
});

test('one update per lock file and run, and a security update goes first', async () => {
  const security = { message: message('Bumps a from 1.0.0 to 1.0.1.', entry('a', '1.0.1')) };
  const other = { files: [['connector/package-lock.json']] };
  const { items, merges } = await decide([{}, security, other]);
  assert.deepEqual(items.map((i) => i.outcome), ['waits', 'merged', 'merged']);
  assert.match(items[0].why, /#2 changes the same lock file/);
  assert.deepEqual(merges.map((m) => m.number), [2, 3]);
});

test('a failed merge does not hold up the next one', async () => {
  const { items } = await decide([{ refuse: 'no' }, {}]);
  assert.deepEqual(items.map((i) => i.outcome), ['yours', 'merged']);
});

test('a merge whose answer got lost is a merge, and is not asked for twice', async () => {
  const { items, merges } = await decide([{ lost: true }, {}]);
  assert.deepEqual([items.map((i) => i.outcome), merges.map((m) => m.number)], [['merged', 'waits'], [1]]);
});

test('a trial run looks as closely as a real one', async () => {
  const { outcome, why } = await one({ mergeable: [false] }, { ctx: { trial: true } });
  assert.deepEqual([outcome, /no longer fits/.test(why)], ['yours', true]);
});

test('nothing is merged in a trial run, or when it was not started from the main branch', async () => {
  for (const ctx of [{ trial: true }, { ref: 'refs/heads/wk/try' }, { ref: 'refs/pull/5/merge' }]) {
    const { items, merges } = await decide([{}, {}], { ctx });
    assert.deepEqual([items.map((i) => i.outcome), merges], [['ready', 'waits'], []]);
  }
});

test('the branch of an update goes away with the merge', async () => {
  for (const pull of [{}, { lost: true }]) {
    const { outcome, why, deleted } = await one(pull);
    assert.deepEqual([outcome, why, deleted], ['merged', '', ['dependabot/npm_and_yarn/a-1.0.1']]);
  }
});

test('the branch stays when nothing went in, or when something was pushed to it since', async () => {
  for (const [pull, more] of [[{}, { ctx: { trial: true } }], [{ refuse: 'no' }], [{ moved: 'other' }]]) assert.deepEqual((await one(pull, more)).deleted, []);
});

test('a branch that cannot be deleted changes nothing about the merge', async () => {
  const said = async (pull) => {
    const { outcome, why } = await one(pull);
    return [outcome, why];
  };
  assert.deepEqual(await said({ gone: true }), ['merged', '']);
  assert.deepEqual(await said({ keep: [422, 'Reference does not exist'] }), ['merged', '']);
  assert.deepEqual(await said({ keep: [403, 'Not allowed'] }), ['merged', 'its branch could not be deleted (GitHub answered 403 Not allowed)']);
});

test('what could not be checked is left alone and says so', async () => {
  const { items, merges } = await decide([{}, { files: [['web/package-lock.json']] }], { registry: { facts: async () => { throw new Error('registry down'); } } });
  assert.deepEqual([items.map((i) => [i.outcome, i.why]), merges], [[['broken', 'registry down'], ['broken', 'registry down']], []]);
});

test('a repository that does not allow squashing', async () => {
  const { merges } = await decide([{}], { repo: { allow_squash_merge: false, allow_merge_commit: false } });
  assert.equal(merges[0].merge_method, 'rebase');
});

test('the title of the merge commit', () => {
  assert.equal(commitTitle({ title: 'Bump Serilog from 1 to 2', number: 7 }), '(chore) bump Serilog from 1 to 2 (#7)');
  assert.equal(commitTitle({ title: 'chore(deps): bump the npm group', number: 8 }), '(chore) bump the npm group (#8)');
});

// ---- Bigger jumps -----------------------------------------------------------------------------

test('the packages a project asks for itself', () => {
  const node = directPackages('package.json', JSON.stringify({
    dependencies: { react: '^19.2.0', mine: 'workspace:*', git: 'github:x/y', alias: 'npm:real@~2.0.0', any: '*', range: '>=1.0.0 <3' }, devDependencies: { ts: '7.1.2' },
  }));
  assert.deepEqual(node.map((p) => `${p.name}@${p.version}`), ['react@19.2.0', 'real@2.0.0', 'ts@7.1.2']);
  const cargo = directPackages('src-tauri/Cargo.toml', '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nserde = { version = "1.0", features = ["derive"] }\nsha2 = "0.11"\nmine = { path = "../mine" }\nrenamed = { package = "real-name", version = "2" }\n\n[target.\'cfg(windows)\'.dependencies]\nwindows = "0.62"\n\n[dev-dependencies.tokio]\nversion = "1.4"\nfeatures = ["full"]\n\n[features]\ndefault = "3"\n');
  assert.deepEqual(cargo.map((p) => `${p.name}@${p.version}`), ['serde@1.0', 'sha2@0.11', 'real-name@2', 'windows@0.62', 'tokio@1.4']);
});

test('only a big step to something newer is listed, once, from the oldest version in use', async () => {
  const files = {
    'package.json': '{"dependencies":{"a":"^2.0.0","b":"^1.0.0","c":"^9.0.0","down":"^1.0.0"}}',
    'web/package.json': '{"dependencies":{"a":"^1.5.0"}}',
    'node_modules/x/package.json': '{"dependencies":{"z":"^1.0.0"}}',
  };
  const gh = { get: async () => ({ tree: Object.keys(files).map((path) => ({ path })) }), file: async (path) => files[/contents\/(.*)\?/.exec(path)[1]] };
  const latest = { a: '3.0.0', b: '1.9.0', c: '8.0.0', z: '5.0.0' };
  const registry = { latest: async ({ name }) => latest[name] ?? Promise.reject(new Error('down')) };
  assert.deepEqual((await biggerJumps({ gh, repo: 'o/r', registry }, 'main')).map((j) => [j.name, j.version, j.latest]), [['a', '1.5.0', '3.0.0']]);
});

test('the page counts what needs somebody, and a title can not become markup', () => {
  const item = (outcome, title = 'x') => ({ number: 1, url: 'https://github.com/o/r/pull/1', title, outcome, why: '' });
  assert.match(summaryPage([item('merged'), item('yours', '<b>|[x](http://evil)')], []), /^## Updates: 1 merged, 1 needs you\n/);
  assert.ok(!/<b>|\[x\]/.test(summaryPage([item('yours', '<b>|[x](http://evil)')], [])));
  assert.match(summaryPage([], []), /nothing needs you\n\nNo open updates\./);
  assert.match(summaryPage([], [{ name: 'a', version: '1.5.0', latest: '3.0.0' }]), /\| a \| 1\.5\.0 \| 3\.0\.0 \|/);
});
