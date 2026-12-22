// Puts the changed code, and the code around it, into one text for the AI review: whole files with
// line numbers and a mark on every line that came or went. A diff alone hides the check that sits ten
// lines up.
import { posix } from 'node:path';
import { isGeneratedPath, isTestPath } from './parse.mjs';

const REVIEWED = /\.(c|cc|cpp|h|hpp|cs|cshtml|razor|fs|vb|java|kt|kts|dart|js|jsx|mjs|cjs|ts|tsx|mts|cts|vue|svelte|astro|py|rb|php|go|rs|swift|scala|lua|sql|graphql|gql|prisma|html|htm|sh|bash|ps1|psm1|bat|cmd|ya?ml|toml|tf|jsonc?|xml|config|csproj|props|conf)$|(^|\/)(Dockerfile|Caddyfile)$/i;
const DATA = /\.(jsonc?|xml)$/i;

const WHOLE_FILE = 900; // lines; a longer file is shown around its changes only
const AROUND = 60;
const LONG_LINE = 1000; // characters; the middle of a longer one is left out
const REMOVED = 60; // lines; of a bigger piece that was taken out in one place only the start is shown
const DATA_LIMIT = 20_000; // characters; a bigger one is data, not code
const CONTEXT_LIMIT = 30_000;

/**
 * What each file gained and lost, from `git diff --unified=0`: the numbers of the added lines, and the
 * text of the removed ones under the number of the line they stood behind.
 */
export function changesIn(diff) {
  const files = new Map();
  const lines = diff.split('\n');
  let file = null;
  for (let i = 0; i < lines.length; i++) {
    const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(lines[i]);
    if (hunk) {
      const [lost, start, won] = [Number(hunk[1] ?? 1), Number(hunk[2]), Number(hunk[3] ?? 1)];
      const removed = [];
      // By the numbers in its heading, so a line of code that looks like a heading stays a line of code.
      for (let left = lost + won; left > 0 && i + 1 < lines.length; ) {
        const line = lines[++i];
        if (line.startsWith('\\')) continue; // "\ No newline at end of file"
        if (line.startsWith('-')) removed.push(line.slice(1));
        left--;
      }
      for (let n = start; file && n < start + won; n++) file.added.add(n);
      if (file && removed.length) file.removed.set(won ? start - 1 : start, removed);
    } else if (lines[i].startsWith('+++ ')) {
      // A name git had to quote holds characters no source file needs, so it is left out.
      const name = /^\+\+\+ b\/(.+?)\t?$/.exec(lines[i])?.[1];
      file = name ? { added: new Set(), removed: new Map() } : null;
      if (file) files.set(name, file);
    }
  }
  return files;
}

/** Tests, and what a tool wrote or somebody else maintains, are left to others. */
export const isReviewed = (path) => REVIEWED.test(path) && !isTestPath(path) && !isGeneratedPath(path);

const short = (line) => (line.length > LONG_LINE ? `${line.slice(0, LONG_LINE - 200)} [...] ${line.slice(-200)}` : line);

/** One file with numbered lines. Every line of it starts with a number, so nothing in it can pass for the frame. */
export function frame(path, text, change) {
  const all = text.replace(/\r\n/g, '\n').split('\n');
  const marks = change && [...change.added, ...change.removed.keys()].sort((a, b) => a - b);
  const near = change && all.length > WHOLE_FILE;
  const out = [];
  const removedAfter = (n) => {
    const lines = change?.removed.get(n) ?? [];
    for (const line of lines.slice(0, REMOVED)) out.push(`${n} - ${short(line)}`);
    if (lines.length > REMOVED) out.push(`${n} - [and ${lines.length - REMOVED} more lines]`);
  };
  removedAfter(0);
  let gap = false;
  let next = 0; // the first mark that is not yet too far behind
  all.forEach((line, i) => {
    const n = i + 1;
    if (near) {
      while (next < marks.length && marks[next] < n - AROUND) next++;
      if (!(marks[next] <= n + AROUND)) {
        if (!gap) out.push('  ...');
        gap = true;
        return;
      }
    }
    gap = false;
    out.push(`${n}${change?.added.has(n) ? ' +' : '  '} ${short(line)}`);
    removedAfter(n);
  });
  return `<file path="${path}"${change ? '' : ' context="yes"'}>\n${out.join('\n')}\n</file>\n`;
}

const ENDINGS = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.rs', '.py', '/index.ts', '/index.tsx', '/index.js', '/mod.rs'];

/** The repository's own files a file imports: relative paths, the usual "@/" for src, and Rust modules. */
export function importsOf(path, text, known) {
  const dir = posix.dirname(path);
  const src = /^(.*?\/)?src(?=\/)/.exec(path)?.[0] ?? 'src';
  const wanted = [
    ...[...text.matchAll(/(?:from|import|require\()\s*['"](\.{1,2}\/[^'"]+)['"]/g)].map((m) => posix.join(dir, m[1])),
    ...[...text.matchAll(/(?:from|import)\s*['"]@\/([^'"]+)['"]/g)].map((m) => posix.join(src, m[1])),
  ];
  if (path.endsWith('.rs')) {
    wanted.push(...[...text.matchAll(/^\s*(?:pub(?:\([^)]*\))? )?mod (\w+);/gm)].map((m) => posix.join(dir, m[1])));
    wanted.push(...[...text.matchAll(/\bcrate::(\w+)/g)].map((m) => posix.join(src, m[1])));
  }
  if (path.endsWith('.py')) wanted.push(...[...text.matchAll(/^\s*from \.(\w+) import/gm)].map((m) => posix.join(dir, m[1])));
  const found = new Set();
  for (const name of wanted) {
    const bare = name.replace(/\.(m|c)?jsx?$/, '');
    const hit = [name, bare].flatMap((n) => ENDINGS.map((e) => n + e)).find((n) => known.has(n));
    if (hit && hit !== path) found.add(hit);
  }
  return found;
}

/**
 * Everything the review gets to see in one go, up to `limit` characters: the changed files first, then
 * what they import, then what imports them. Changed files that did not fit are named, and `only` picks
 * those for the next go.
 */
export function pack({ diff, files, read, limit, only }) {
  const known = new Set(files);
  // A submodule, or a link that leads nowhere, is in the list of files without being one.
  const open = (path) => {
    try {
      return read(path);
    } catch {
      return null;
    }
  };
  const parts = [];
  const lengths = new Map();
  const leftOut = [];
  let used = 0;
  const add = (path, text, change) => {
    const part = frame(path, text, change);
    if (used + part.length > limit) return false;
    parts.push(part);
    lengths.set(path, text.split('\n').length);
    used += part.length;
    return true;
  };

  const isCode = (path, text) => text !== null && (!DATA.test(path) || text.length <= DATA_LIMIT);
  const changed = [...changesIn(diff)]
    .filter(([path, { added, removed }]) => (added.size || removed.size) && known.has(path) && isReviewed(path) && (!only || only.includes(path)))
    .map(([path, change]) => ({ path, change, text: open(path) }))
    .filter((f) => isCode(f.path, f.text));
  // The smallest first, so one huge file costs itself and not all the others.
  for (const f of [...changed].sort((a, b) => a.text.length - b.text.length)) if (!add(f.path, f.text, f.change)) leftOut.push(f.path);
  const read1 = parts.length;

  const inside = new Set(changed.map((f) => f.path));
  const imports = new Set(changed.flatMap((f) => [...importsOf(f.path, f.text, known)]));
  const importers = [];
  if (inside.size) {
    for (const path of files) {
      if (inside.has(path) || imports.has(path) || !/\.(ts|tsx|js|jsx|mjs|vue|svelte|rs|py)$/.test(path)) continue;
      const text = open(path);
      if (text !== null && [...importsOf(path, text, known)].some((p) => inside.has(p))) importers.push(path);
    }
  }
  for (const path of [...imports, ...importers]) {
    if (inside.has(path)) continue;
    const text = isReviewed(path) ? open(path) : null;
    if (isCode(path, text) && text.length <= CONTEXT_LIMIT) add(path, text, null);
  }
  return { text: parts.join('\n'), changed: read1, context: parts.length - read1, leftOut, lengths };
}
