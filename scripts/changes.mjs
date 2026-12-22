// What changed: the commits of a pull request or a push, or what came in during the last days on a
// scheduled run.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

/** One day more than a week, so a scheduled run that starts late leaves no gap. */
export const DAYS = 8;
const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
const REF = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;

export const gitIn = (cwd) => (...args) =>
  execFileSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });

/** A scheduled run, or one started by hand, looks at the repository as a whole. */
export const isFullRun = (event) => event === 'schedule' || event === 'workflow_dispatch';

export function readEvent(path = process.env.GITHUB_EVENT_PATH) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return {};
  }
}

/** @returns {Promise<{base: string, label: string}>} `base` is the commit (or the empty tree) to compare with. */
export async function changeRange({ event, baseRef = '', before = '', ref = '', repo, github, now = Date.now() }, git) {
  if (event === 'pull_request') {
    // A name starting with "-" would be read by git as an option, so only a plain ref name is used.
    if (!REF.test(baseRef)) throw new Error('unexpected base branch name');
    return { base: git('merge-base', `origin/${baseRef}`, 'HEAD').trim(), label: 'this pull request' };
  }
  if (event === 'push') return { base: exists(before, git) ? before : parentOf('HEAD', git), label: 'this push' };

  const since = now - DAYS * 86_400_000;
  const base = (await cameIn({ ref, repo, github, since }, git).catch(() => '')) || writtenBefore(since, git);
  return { base, label: `the last ${DAYS} days` };
}

/**
 * Where the branch stood before the first push of those days, by GitHub's own clock. The date in a commit
 * is when it was made, and one that lay on a laptop for two weeks would be taken for an old one.
 */
async function cameIn({ ref, repo, github, since }, git) {
  if (!ref.startsWith('refs/heads/')) return '';
  const pushes = await github.all(`/repos/${repo}/activity?ref=${encodeURIComponent(ref)}&time_period=month&per_page=100`);
  if (!pushes.length) return '';
  const [first] = pushes.filter((p) => Date.parse(p.timestamp) >= since).sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
  if (!first) return git('rev-parse', 'HEAD').trim();
  return exists(first.before, git) ? first.before : '';
}

/** The same by the dates in the commits, for a branch that is new or whose pushes cannot be listed. */
function writtenBefore(since, git) {
  return git('rev-list', '-1', '--first-parent', `--before=${new Date(since).toISOString()}`, 'HEAD').trim() || EMPTY_TREE;
}

function exists(sha, git) {
  if (!/^[0-9a-f]{40}$/.test(sha) || /^0+$/.test(sha)) return false;
  try {
    git('cat-file', '-e', `${sha}^{commit}`);
    return true;
  } catch {
    return false;
  }
}

function parentOf(ref, git) {
  try {
    return git('rev-parse', '--verify', '--quiet', `${ref}^`).trim() || EMPTY_TREE;
  } catch {
    return EMPTY_TREE;
  }
}

/** The commits the range added, to tell a new line from an old one. */
export function newCommits(base, git) {
  const range = base === EMPTY_TREE ? ['HEAD'] : [`${base}..HEAD`];
  return new Set(git('rev-list', ...range).split('\n').filter(Boolean));
}

/** Whether the line of a finding was last touched by one of those commits. */
export function isNewLine(finding, commits, git) {
  if (!finding.file || !finding.line) return false;
  try {
    const blame = git('blame', '--porcelain', '-L', `${finding.line},${finding.line}`, 'HEAD', '--', finding.file);
    return commits.has(blame.slice(0, 40));
  } catch {
    return false;
  }
}
