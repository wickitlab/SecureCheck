// Puts the changed code, and the code around it, into one text for the AI review: whole files with
// line numbers and a mark on every changed line. A diff alone hides the check that sits ten lines up.
import { posix } from 'node:path';
import { isGeneratedPath, isTestPath } from './parse.mjs';

const REVIEWED = /\.(c|cc|cpp|h|hpp|cs|cshtml|razor|fs|vb|java|kt|kts|dart|js|jsx|mjs|cjs|ts|tsx|mts|cts|vue|svelte|astro|py|rb|php|go|rs|swift|scala|lua|sql|graphql|gql|prisma|html|htm|sh|bash|ps1|psm1|bat|cmd|ya?ml|toml|tf|jsonc?|xml|config|csproj|props|conf)$|(^|\/)(Dockerfile|Caddyfile)$/i;
const DATA = /\.(jsonc?|xml|html?)$/i;

const WHOLE_FILE = 900; // lines; a longer file is shown around its changes only
const AROUND = 60;
const DATA_LIMIT = 20_000; // characters; a bigger one is data, not code
const CONTEXT_LIMIT = 30_000;

/** Which lines each file gained, from `git diff --unified=0`. */
export function changedLines(diff) {
  const files = new Map();
  let lines = null;
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ ')) {
      lines = null;
      // A name git had to quote holds characters no source file needs, so it is left out.
      const name = /^\+\+\+ b\/(.+?)\t?$/.exec(line)?.[1];
      if (name) files.set(name, (lines = new Set()));
      continue;
    }
    const hunk = lines && /^@@ -\S+ \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (!hunk) continue;
    const [start, count] = [Number(hunk[1]), Number(hunk[2] ?? 1)];
    for (let n = start; n < start + count; n++) lines.add(n);
  }
  return files;
}

export function isReviewed(path, text) {
  if (!REVIEWED.test(path) || isTestPath(path) || isGeneratedPath(path)) return false;
  return !DATA.test(path) || text.length <= DATA_LIMIT;
}

/** One file with numbered lines. Every line of it starts with a number, so nothing in it can pass for the frame. */
export function frame(path, text, changed) {
  const all = text.replace(/\r\n/g, '\n').split('\n');
  const near = all.length > WHOLE_FILE && changed;
  const out = [];
  let gap = false;
  for (let i = 0; i < all.length; i++) {
    const n = i + 1;
    if (near && !closeTo(changed, n)) {
      if (!gap) out.push('  ...');
      gap = true;
      continue;
    }
    gap = false;
    out.push(`${n}${changed?.has(n) ? ' +' : '  '} ${all[i]}`);
  }
  return `<file path="${path}"${changed ? '' : ' context="yes"'}>\n${out.join('\n')}\n</file>\n`;
}

function closeTo(changed, n) {
  for (let d = 0; d <= AROUND; d++) if (changed.has(n - d) || changed.has(n + d)) return true;
  return false;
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
 * Everything the review gets to see, up to `limit` characters: the changed files first, then what they
 * import, then what imports them. Changed files that did not fit are named, never dropped in silence.
 */
export function pack({ diff, files, read, limit }) {
  const changes = changedLines(diff);
  const known = new Set(files);
  const parts = [];
  const lengths = new Map();
  const leftOut = [];
  let used = 0;
  const add = (path, text, changed) => {
    const part = frame(path, text, changed);
    if (used + part.length > limit) return false;
    parts.push(part);
    lengths.set(path, text.split('\n').length);
    used += part.length;
    return true;
  };

  const changed = [...changes].filter(([path, lines]) => lines.size && known.has(path)).map(([path, lines]) => ({ path, lines, text: read(path) }))
    .filter((f) => isReviewed(f.path, f.text));
  // The smallest first, so one huge file costs itself and not all the others.
  for (const f of [...changed].sort((a, b) => a.text.length - b.text.length)) if (!add(f.path, f.text, f.lines)) leftOut.push(f.path);
  const read1 = parts.length;

  const inside = new Set(changed.map((f) => f.path));
  const imports = new Set(changed.flatMap((f) => [...importsOf(f.path, f.text, known)]));
  const importers = [];
  if (inside.size) {
    for (const path of files) {
      if (inside.has(path) || imports.has(path) || !/\.(ts|tsx|js|jsx|mjs|vue|svelte|rs|py)$/.test(path)) continue;
      const text = read(path);
      if ([...importsOf(path, text, known)].some((p) => inside.has(p))) importers.push(path);
    }
  }
  for (const path of [...imports, ...importers]) {
    if (inside.has(path)) continue;
    const text = read(path);
    if (isReviewed(path, text) && text.length <= CONTEXT_LIMIT) add(path, text, null);
  }
  return { text: parts.join('\n'), changed: read1, context: parts.length - read1, leftOut, lengths };
}
