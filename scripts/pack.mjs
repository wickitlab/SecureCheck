// Puts the changed code, and the code around it, into one text for the AI review: whole files with
// line numbers and a mark on every line that came or went. A diff alone hides the check that sits ten
// lines up.
import { posix } from 'node:path';
import { isGeneratedPath, isTestPath } from './parse.mjs';

const kinds = (...lists) => lists.join(' ').replaceAll(' ', '|');

// Whatever is text gets read, so a language nobody thought of is not passed over in silence. Except for
// words, looks, data and programs. Keys have a check of their own and are nothing to send around.
const NOT_CODE = new RegExp(`\\.(${kinds(
  'md markdown rst adoc txt log pdf',
  'css scss sass less svg png jpe?g gif webp avif ico psd ttf otf woff2? eot mp3 ogg wav m4a mp4 webm mov',
  'csv tsv jsonl ndjson geojson map po snap sum db sqlite parquet',
  'zip gz tgz xz 7z jar exe dll so dylib wasm',
  'env pem key p12 pfx jks keystore',
)})$|(^|/)(LICEN[CS]E[^/]*|COPYING|NOTICE|AUTHORS|VERSION|\\.env[^/]*|\\.git(ignore|attributes|keep)|\\.\\w+ignore|\\.editorconfig|\\.nvmrc|\\.[\\w-]+-version)$`, 'i');
const CODE_ALL_THE_SAME = /(^|\/)(requirements[^/]*|CMakeLists)\.txt$/i;

// Of these it is certain, so they are read whatever their size. Any other file is taken for data when a lot
// of it would have to be shown.
const CODE = new RegExp(`\\.(${kinds(
  'c cc cpp cxx h hh hpp cs fs vb java kt kts scala groovy gradle dart swift m mm go rs zig',
  'js jsx mjs cjs ts tsx mts cts vue svelte astro html? cshtml razor xaml ejs erb hbs jsp aspx twig',
  'py rb php pl lua ex exs sql graphql gql prisma proto sh bash zsh ps1 psm1 bat cmd vbs',
  'ya?ml toml tf hcl conf config csproj props targets',
)})$|(^|/)(Dockerfile|Caddyfile|Makefile|Jenkinsfile)$`, 'i');

const WHOLE_FILE = 900; // lines; a longer file is shown around its changes only
const AROUND = 60;
const LONG_LINE = 1000; // characters; of a longer one only both ends are shown
const LONG_CHANGED_LINE = 20_000; // the same for one that came or went
const REMOVED = 200; // lines; of a bigger piece that was taken out in one place only the start is shown
const DATA_LIMIT = 20_000; // characters
const CONTEXT_LIMIT = 30_000;

/** Tests, and what a tool wrote or somebody else maintains, are left to others. */
export const isReviewed = (path) => (!NOT_CODE.test(path) || CODE_ALL_THE_SAME.test(path)) && !isTestPath(path) && !isGeneratedPath(path);

const CODINGS = { fffe: 'utf-16le', feff: 'utf-16be' };

/** The text in a file. Windows PowerShell writes scripts in UTF-16. */
export const decode = (bytes) => new TextDecoder(CODINGS[bytes.subarray(0, 2).toString('hex')]).decode(bytes);

/** Whether a person could read it. A few odd bytes in a script do not make it a picture. */
const isText = (text) => (text.match(/[^\P{C}\s]|\u{fffd}/gu)?.length ?? 0) <= text.length / 20;

// A submodule, or a link that leads nowhere, is in the list of files without being one.
const tryTo = (read, path) => {
  try {
    return read(path);
  } catch {
    return null;
  }
};

/**
 * What changed since `base` in everything that counts as code. Git shows nothing of a file it takes for
 * binary, and one line in .gitattributes makes it take any file for that, so this decides for itself.
 * `passed` are the ones that should be code and can not be read.
 */
export function codeDiff(base, { git, read, atOnce = 1000 }) {
  const names = [];
  const passed = [];
  for (const entry of git('diff', '--numstat', '--no-renames', '-z', base, 'HEAD').split('\0')) {
    const [, lines, name] = /^(\S+)\t\S+\t(.+)$/s.exec(entry) ?? [];
    if (!name || !isReviewed(name)) continue;
    const text = () => tryTo(read, name) ?? tryTo((deleted) => git('show', `${base}:${deleted}`), name) ?? '\0';
    if (lines !== '-' || isText(text())) names.push(name);
    else if (CODE.test(name)) passed.push(name);
  }
  const parts = [];
  for (let i = 0; i < names.length; i += atOnce) {
    parts.push(git('--literal-pathspecs', '-c', 'core.quotePath=false', 'diff', '--text', '--unified=0', '--find-renames',
      '--no-color', '--no-ext-diff', '--no-textconv', base, 'HEAD', '--', ...names.slice(i, i + atOnce)));
  }
  return { diff: parts.join(''), passed };
}

const LETTERS = { a: '\x07', b: '\b', t: '\t', n: '\n', v: '\v', f: '\f', r: '\r' };

/** A name from the heading of a diff. Git puts one with odd characters in quotes. */
function nameOf(said, side = '') {
  const name = said.startsWith('"')
    ? said.slice(1, -1).replace(/\\(?:([0-7]{3})|(.))/g, (_, code, letter) => (code ? String.fromCharCode(Number.parseInt(code, 8)) : LETTERS[letter] ?? letter))
    : said.replace(/\t$/, '');
  return name.slice(side.length);
}

/**
 * What each file gained and lost, from `git diff --unified=0`: the numbers of the added lines, and the
 * text of the removed ones under the number of the line they stood behind. `gone` is a file that was
 * deleted, `was` the old name of one that was moved.
 */
export function changesIn(diff) {
  const files = new Map();
  const lines = diff.split('\n');
  let file = null;
  let from = '';
  const start = (name, more) => {
    file = files.get(name) ?? { added: new Set(), removed: new Map(), ...more };
    files.set(name, file);
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (hunk) {
      const [lost, first, won] = [Number(hunk[1] ?? 1), Number(hunk[2]), Number(hunk[3] ?? 1)];
      const removed = [];
      // By the numbers in its heading, so a line of code that looks like a heading stays a line of code.
      for (let left = lost + won; left > 0 && i + 1 < lines.length; ) {
        const text = lines[++i];
        if (text.startsWith('\\')) continue; // "\ No newline at end of file"
        // UTF-16 comes out with an empty byte beside every letter.
        if (text.startsWith('-')) removed.push(text.slice(1).replaceAll('\0', ''));
        left--;
      }
      for (let n = first; file && n < first + won; n++) file.added.add(n);
      if (file && removed.length) file.removed.set(won ? first - 1 : first, removed);
    } else if (line.startsWith('diff --git ')) file = null;
    else if (line.startsWith('rename from ')) from = nameOf(line.slice(12));
    else if (line.startsWith('rename to ')) start(nameOf(line.slice(10)), { was: from });
    else if (line.startsWith('--- ')) from = nameOf(line.slice(4), 'a/');
    else if (line === '+++ /dev/null') start(from, { gone: true });
    else if (line.startsWith('+++ ')) start(nameOf(line.slice(4), 'b/'));
  }
  return files;
}

const ends = (line, max) => (line.length > max ? `${line.slice(0, max - 200)} [...] ${line.slice(-200)}` : line);

/** One file with numbered lines. Every line of it starts with a number, so nothing in it can pass for the frame. */
export function frame(path, text, change) {
  const all = change?.gone ? [] : text.replace(/\r\n/g, '\n').split('\n');
  const marks = change && [...change.added, ...change.removed.keys()].sort((a, b) => a - b);
  const near = change && all.length > WHOLE_FILE;
  const out = [];
  const removedAfter = (n) => {
    const lines = change?.removed.get(n) ?? [];
    for (const line of lines.slice(0, REMOVED)) out.push(`${n} - ${ends(line.replace(/\r$/, ''), LONG_CHANGED_LINE)}`);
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
    const isNew = change?.added.has(n);
    out.push(`${n}${isNew ? ' +' : '  '} ${ends(line, isNew ? LONG_CHANGED_LINE : LONG_LINE)}`);
    removedAfter(n);
  });
  const about = !change ? ' context="yes"' : change.gone ? ' gone="yes"' : change.was ? ` was=${JSON.stringify(change.was)}` : '';
  return `<file path=${JSON.stringify(path)}${about}>\n${out.join('\n')}\n</file>\n`;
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
 * what they import, then what imports them. `leftOut` are changed files that did not fit, and `only`
 * picks those for the next go. `passed` are big data files, and code with a line too long to show.
 */
export function pack({ diff, files, read, limit, only }) {
  const known = new Set(files);
  const parts = [];
  const lengths = new Map();
  let used = 0;
  const add = (path, text, part) => {
    if (used + part.length > limit) return false;
    parts.push(part);
    lengths.set(path, text.split('\n').length);
    used += part.length;
    return true;
  };

  const passed = [];
  const changed = [];
  for (const [path, change] of changesIn(diff)) {
    const counts = change.added.size || change.removed.size || change.was;
    if (!counts || !isReviewed(path) || (only && !only.includes(path)) || !(change.gone || known.has(path))) continue;
    const text = change.gone ? '' : tryTo(read, path);
    if (text === null) continue;
    const part = frame(path, text, change);
    if (!CODE.test(path) && part.length > DATA_LIMIT) passed.push(path);
    else changed.push({ path, text, change, part });
  }
  const leftOut = [];
  // The smallest first, so one huge file costs itself and not all the others.
  for (const { path, text, change, part } of changed.sort((a, b) => a.part.length - b.part.length)) {
    if (!add(path, text, part)) leftOut.push(path);
    else if (text.split('\n').some((line, i) => line.length > LONG_CHANGED_LINE && change.added.has(i + 1))) passed.push(path);
  }
  const count = parts.length;
  const own = used;

  const inside = new Set(changed.map((f) => f.path));
  const imports = new Set(changed.flatMap((f) => [...importsOf(f.path, f.text, known)]));
  const importers = [];
  if (inside.size) {
    for (const path of files) {
      if (inside.has(path) || imports.has(path) || !/\.(ts|tsx|js|jsx|mjs|vue|svelte|rs|py)$/.test(path)) continue;
      const text = tryTo(read, path);
      if (text !== null && [...importsOf(path, text, known)].some((p) => inside.has(p))) importers.push(path);
    }
  }
  for (const path of [...imports, ...importers]) {
    if (inside.has(path) || !isReviewed(path)) continue;
    const text = tryTo(read, path);
    if (text !== null && text.length <= (CODE.test(path) ? CONTEXT_LIMIT : DATA_LIMIT)) add(path, text, frame(path, text, null));
  }
  return { text: parts.join('\n'), changed: count, context: parts.length - count, own, leftOut, passed, lengths };
}
