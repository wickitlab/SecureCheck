import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { changeRange, gitIn, isNewLine, newCommits } from './changes.mjs';

const DAY = 86_400_000;
const now = Date.now();
let dir;
let git;
const sha = {};

function commit(name, file, text, daysAgo) {
  writeFileSync(join(dir, file), text);
  const date = new Date(now - daysAgo * DAY).toISOString();
  const env = { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date };
  const run = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, env, stdio: 'ignore' });
  run('add', '.');
  run('commit', '-m', name);
  sha[name] = git('rev-parse', 'HEAD').trim();
}

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'changes-'));
  git = gitIn(dir);
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: dir });
  commit('old', 'a.txt', 'one\ntwo\n', 30);
  commit('week', 'a.txt', 'one\ntwo\nthree\n', 7.5);
  commit('today', 'a.txt', 'one\nTWO\nthree\n', 0.5);
  git('update-ref', 'refs/remotes/origin/main', sha.week);
});
after(() => rmSync(dir, { recursive: true, force: true }));

const base = async (run) => (await changeRange(run, git)).base;

test('a pull request is compared with where it left the base branch', async () => {
  assert.equal(await base({ event: 'pull_request', baseRef: 'main' }), sha.week);
});

test('a base name that git could read as an option is refused', async () => {
  await assert.rejects(base({ event: 'pull_request', baseRef: '--upload-pack=x' }), /unexpected/);
});

test('a push is compared with what was there before, or with its parent after a forced one', async () => {
  assert.equal(await base({ event: 'push', before: sha.old }), sha.old);
  assert.equal(await base({ event: 'push', before: '0'.repeat(40) }), sha.week);
  assert.equal(await base({ event: 'push', before: 'f'.repeat(40) }), sha.week);
});

/** A weekly run of a branch that got these pushes: how many days ago, and where the branch stood before. */
function weekly(pushes, more = {}) {
  const asked = [];
  const github = {
    all: async (path) => {
      asked.push(path);
      if (pushes instanceof Error) throw pushes;
      return pushes.map(([days, before]) => ({ timestamp: new Date(now - days * DAY).toISOString(), before }));
    },
  };
  return base({ event: 'schedule', ref: 'refs/heads/main', repo: 'o/r', github, ...more }).then((from) => ({ from, asked }));
}

test('the weekly run goes by when a commit came in, not by when it was written', async () => {
  // "old" was written 30 days ago and pushed yesterday, together with everything after it.
  const first = 'a'.repeat(40);
  assert.equal((await weekly([[0.5, sha.week], [7.9, sha.old], [8.1, first], [20, first]])).from, sha.old);
  assert.equal((await weekly([[0.5, sha.old]])).from, sha.old);
  const { from, asked } = await weekly([[9, sha.old], [12, first]]);
  assert.equal(from, sha.today);
  assert.deepEqual(asked, ['/repos/o/r/activity?ref=refs%2Fheads%2Fmain&time_period=month&per_page=100']);
});

test('the dates in the commits are used when the pushes say nothing', async () => {
  // Eight days, so a run that starts late leaves no gap.
  assert.equal((await weekly(new Error('GitHub answered 403'))).from, sha.old);
  assert.equal((await weekly([])).from, sha.old);
  // The branch is new, or somebody forced another history onto it.
  assert.equal((await weekly([[1, '0'.repeat(40)]])).from, sha.old);
  assert.equal((await weekly([[1, 'f'.repeat(40)]])).from, sha.old);
  const tag = await weekly([[1, sha.week]], { ref: 'refs/tags/v1' });
  assert.deepEqual([tag.from, tag.asked], [sha.old, []]);
});

test('a repository younger than that is new from its first commit on', async () => {
  const { from } = await weekly([], { now: now - 25 * DAY });
  assert.equal(newCommits(from, git).size, 3);
});

test('a finding is new when its own line changed, not when its file did', () => {
  const commits = newCommits(sha.week, git);
  assert.ok(isNewLine({ file: 'a.txt', line: 2 }, commits, git));
  assert.ok(!isNewLine({ file: 'a.txt', line: 1 }, commits, git));
  assert.ok(!isNewLine({ file: 'gone.txt', line: 1 }, commits, git));
  assert.ok(!isNewLine({ file: 'a.txt' }, commits, git));
});
