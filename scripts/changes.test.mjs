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

test('a pull request is compared with where it left the base branch', () => {
  assert.equal(changeRange({ event: 'pull_request', baseRef: 'main' }, git).base, sha.week);
});

test('a base name that git could read as an option is refused', () => {
  assert.throws(() => changeRange({ event: 'pull_request', baseRef: '--upload-pack=x' }, git), /unexpected/);
});

test('a push is compared with what was there before, or with its parent after a forced one', () => {
  assert.equal(changeRange({ event: 'push', before: sha.old }, git).base, sha.old);
  assert.equal(changeRange({ event: 'push', before: '0'.repeat(40) }, git).base, sha.week);
  assert.equal(changeRange({ event: 'push', before: 'f'.repeat(40) }, git).base, sha.week);
});

test('the weekly run looks back eight days, so a late start leaves no gap', () => {
  assert.equal(changeRange({ event: 'schedule' }, git).base, sha.old);
});

test('a repository younger than that is new from its first commit on', () => {
  const { base } = changeRange({ event: 'schedule', now: now - 25 * DAY }, git);
  assert.equal(newCommits(base, git).size, 3);
});

test('a finding is new when its own line changed, not when its file did', () => {
  const commits = newCommits(sha.week, git);
  assert.ok(isNewLine({ file: 'a.txt', line: 2 }, commits, git));
  assert.ok(!isNewLine({ file: 'a.txt', line: 1 }, commits, git));
  assert.ok(!isNewLine({ file: 'gone.txt', line: 1 }, commits, git));
  assert.ok(!isNewLine({ file: 'a.txt' }, commits, git));
});
