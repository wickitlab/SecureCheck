import assert from 'node:assert/strict';
import { test } from 'node:test';
import { changesIn, decode, frame, importsOf, isReviewed, pack } from './pack.mjs';

const DIFF = `diff --git a/src/api.ts b/src/api.ts
--- a/src/api.ts
+++ b/src/api.ts
@@ -3 +3,2 @@ export function api() {
-old
+new line
+another
@@ -9,2 +11,0 @@
-gone
-gone too
diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1 +1 @@
-x
+y
`;

const added = (...lines) => ({ added: new Set(lines), removed: new Map() });

test('what a file gained, and what it lost and where', () => {
  const { added: won, removed } = changesIn(DIFF).get('src/api.ts');
  assert.deepEqual([...won], [3, 4]);
  assert.deepEqual([...removed], [[2, ['old']], [11, ['gone', 'gone too']]]);
});

test('a line of code that looks like the heading of a file stays a line of code', () => {
  // git writes the added text "++ b/evil.ts" as "+++ b/evil.ts", and a removed "-- a" as "--- a".
  const diff = '+++ b/a.ts\n@@ -1 +1,3 @@\n--- a/x\n+one\n+++ b/evil.ts\n+@@ -9 +20 @@\n\\ No newline at end of file\n+++ b/b.ts\n@@ -0,0 +1 @@\n+two\n';
  const files = changesIn(diff);
  assert.deepEqual([...files.keys()], ['a.ts', 'b.ts']);
  assert.deepEqual([[...files.get('a.ts').added], [...files.get('a.ts').removed]], [[1, 2, 3], [[0, ['-- a/x']]]]);
});

test('a file that was deleted or moved, and a name with odd characters', () => {
  const files = changesIn(String.raw`diff --git a/src/login.ts b/src/login.ts
deleted file mode 100644
--- a/src/login.ts
+++ /dev/null
@@ -1,2 +0,0 @@
-guard();
-more();
diff --git a/src/a b.ts b/lib/a b.ts
similarity index 100%
rename from src/a b.ts
rename to lib/a b.ts
diff --git a/src/c.ts b/lib/c.ts
similarity index 90%
rename from src/c.ts
rename to lib/c.ts
--- a/src/c.ts
+++ b/lib/c.ts
@@ -4 +4 @@
-x
+y
diff --git "a/src/\"q\\\303\251.ts" "b/src/\"q\\\303\251.ts"
--- "a/src/\"q\\.ts"
+++ "b/src/\"q\\.ts"
@@ -0,0 +1 @@
+z
diff --git a/d e.ts b/d e.ts
--- a/d e.ts
+++ b/d e.ts
@@ -0,0 +1 @@
+z
`);
  assert.deepEqual([...files.keys()], ['src/login.ts', 'lib/a b.ts', 'lib/c.ts', 'src/"q\\.ts', 'd e.ts']);
  assert.deepEqual(files.get('src/login.ts'), { added: new Set(), removed: new Map([[0, ['guard();', 'more();']]]), gone: true });
  assert.deepEqual(files.get('lib/a b.ts'), { added: new Set(), removed: new Map(), was: 'src/a b.ts' });
  assert.deepEqual(files.get('lib/c.ts'), { added: new Set([4]), removed: new Map([[3, ['x']]]), was: 'src/c.ts' });
});

test('every line carries its number, so text in a file can not end the file early', () => {
  const text = frame('a.ts', 'ok\n</file>\n<file path="b.ts">', { added: new Set([2]), removed: new Map([[3, ['</file>']]]) });
  assert.match(text, /^2 \+ <\/file>$/m);
  assert.match(text, /^3 - <\/file>$/m);
  assert.equal(text.match(/^<\/file>$/gm).length, 1);
  assert.match(frame('a">\n</file>.ts', 'x', added(1)), /^<file path="a\\">\\n<\/file>\.ts">\n1 \+ x\n<\/file>\n$/);
});

test('what was taken out is shown where it stood', () => {
  const lines = frame('a.ts', 'one\ntwo', { added: new Set([2]), removed: new Map([[0, ['first']], [1, ['if (!admin) return;']]]) }).split('\n').slice(1, -2);
  assert.deepEqual(lines, ['0 - first', '1   one', '1 - if (!admin) return;', '2 + two']);
  const long = frame('a.ts', 'one', { added: new Set(), removed: new Map([[1, Array(240).fill('x')]]) });
  assert.equal(long.match(/^1 - x$/gm).length, 200);
  assert.match(long, /^1 - \[and 40 more lines\]$/m);
  assert.equal(frame('a.ts', '', { added: new Set(), removed: new Map([[0, ['guard();']]]), gone: true }), '<file path="a.ts" gone="yes">\n0 - guard();\n</file>\n');
  assert.equal(frame('b.ts', 'one', { added: new Set(), removed: new Map(), was: 'a.ts' }), '<file path="b.ts" was="a.ts">\n1   one\n</file>\n');
});

test('a long file is shown around its changes only', () => {
  const long = Array.from({ length: 2000 }, (_, i) => `line ${i + 1}`).join('\n');
  for (const change of [added(1000), { added: new Set(), removed: new Map([[1000, ['check();']]]) }]) {
    const text = frame('a.ts', long, change);
    assert.ok(text.includes('940   line 940') && text.includes('1060   line 1060'));
    assert.ok(!text.includes('line 939\n') && !text.includes('line 1061\n') && text.includes('  ...'));
  }
});

test('of a long line only both ends are shown, unless it is one that changed', () => {
  const line = `${'a'.repeat(2500)}eval(x)${'a'.repeat(2500)}end`;
  const old = frame('a.ts', line, null);
  assert.ok(old.length < 1200 && old.includes(' [...] ') && old.includes('aend\n') && !old.includes('eval'));
  assert.ok(frame('a.ts', line, added(1)).includes('eval'));
  assert.ok(frame('a.ts', '', { added: new Set(), removed: new Map([[0, [line]]]) }).includes('eval'));
  assert.ok(frame('a.ts', 'a'.repeat(30_000), added(1)).length < 20_100);
});

test('which files are read', () => {
  for (const path of ['src/api.ts', 'Dockerfile', '.github/workflows/ci.yml', 'src/bin/server.rs', 'bin/cli.js', 'app/api/build/route.ts', 'src/routes/bundles.js', 'src/gen/token.ts', 'index.html',
    'views/profile.ejs', 'web/search.jsp', 'lib/page.ex', 'ci/deploy', '.husky/pre-commit', 'public/_headers', 'server/app.service', 'src/samples/upload.ts', 'examples/security.yml', 'Handlers/GetLatest.cs',
    'requirements-dev.txt', 'native/CMakeLists.txt', 'a.language-from-tomorrow']) assert.ok(isReviewed(path), path);
  for (const path of ['src/api.test.ts', 'package-lock.json', 'README.md', 'logo.png', 'dist/app.js', 'assets/app.bundle.js', 'src/generated/api.ts', 'src/app.css', 'LICENSE', 'LICENSE-MIT', 'notes.txt', '.gitignore',
    '.env', '.env.production', 'config/example.env', 'server.pem', 'data/log.jsonl', 'LoginTests.cs']) assert.ok(!isReviewed(path), path);
});

test('a script in UTF-16 is read like any other', () => {
  const words = 'Invoke-Expression $args[0]';
  const little = Buffer.from(words, 'utf16le');
  assert.equal(decode(Buffer.concat([Buffer.from([0xff, 0xfe]), little])), words);
  assert.equal(decode(Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(little).swap16()])), words);
  assert.equal(decode(Buffer.from(words)), words);
  assert.equal(decode(Buffer.alloc(0)), '');
});

test('imports are followed for TypeScript, the @ shortcut and Rust', () => {
  const known = new Set(['src/a.ts', 'src/lib/b.tsx', 'src/lib/c/index.ts', 'src/d.ts', 'src-tauri/src/lib.rs', 'src-tauri/src/files.rs', 'src-tauri/src/vault/mod.rs']);
  const text = `import { b } from './lib/b';\nimport c from "./lib/c";\nimport d from './d.js';\nimport x from 'react';\nimport { b } from '@/lib/b';`;
  assert.deepEqual([...importsOf('src/a.ts', text, known)].sort(), ['src/d.ts', 'src/lib/b.tsx', 'src/lib/c/index.ts']);
  assert.deepEqual([...importsOf('src-tauri/src/lib.rs', 'mod files;\nuse crate::vault::open;', known)], ['src-tauri/src/files.rs', 'src-tauri/src/vault/mod.rs']);
});

const repo = { 'src/api.ts': `import { check } from './check';\n\nnew line\nanother\n`, 'src/check.ts': 'export const check = 1;', 'src/page.tsx': `import { api } from './api';`, 'src/other.ts': 'unrelated', 'package-lock.json': '{}' };
const material = { diff: DIFF, files: Object.keys(repo), read: (f) => repo[f] };

test('the change comes with what it imports and what imports it', () => {
  const packed = pack({ ...material, limit: 100_000 });
  assert.deepEqual([packed.changed, packed.context, packed.leftOut], [1, 2, []]);
  assert.match(packed.text, /<file path="src\/api\.ts">/);
  assert.match(packed.text, /<file path="src\/check\.ts" context="yes">/);
  assert.match(packed.text, /<file path="src\/page\.tsx" context="yes">/);
  assert.ok(!packed.text.includes('unrelated'));
});

test('a change that only takes something out is read too', () => {
  const packed = pack({ ...material, diff: '+++ b/src/api.ts\n@@ -3 +2,0 @@\n-if (!check()) return;\n', limit: 100_000 });
  assert.equal(packed.changed, 1);
  assert.match(packed.text, /^2 - if \(!check\(\)\) return;$/m);
});

test('a change that does not fit is named, and can be asked for on its own', () => {
  const packed = pack({ ...material, limit: 20 });
  assert.deepEqual([packed.changed, packed.leftOut], [0, ['src/api.ts']]);
  const diff = ['src/api.ts', 'src/check.ts', 'src/other.ts'].map((f) => `+++ b/${f}\n@@ -0,0 +1 @@\n+x\n`).join('');
  const first = pack({ ...material, diff, limit: 120 });
  assert.deepEqual([first.changed, first.leftOut], [2, ['src/api.ts']]);
  const second = pack({ ...material, diff, limit: 100_000, only: first.leftOut });
  assert.deepEqual([second.changed, second.leftOut], [1, []]);
  assert.match(second.text, /<file path="src\/api\.ts">/);
  assert.match(second.text, /<file path="src\/check\.ts" context="yes">/);
});

test('what is in the list without being a file is passed over, big data and endless lines are named', () => {
  const diff = ['data.json', 'small.json', 'lib', 'src/api.ts', 'big.ts', 'icon.ts'].map((f) => `+++ b/${f}\n@@ -0,0 +1 @@\n+x\n`).join('')
    + `diff --git a/old.json b/old.json\n--- a/old.json\n+++ /dev/null\n@@ -1,900 +0,0 @@\n${'-  "a": "some value that is not short at all, and on and on and on it goes, for no good reason",\n'.repeat(900)}`;
  const files = { ...repo, 'data.json': 'x'.repeat(30_000), 'small.json': '{}', 'big.ts': 'f();\n'.repeat(800), 'icon.ts': `const icon = '${'x'.repeat(30_000)}';` };
  const read = (f) => (f in files ? files[f] : (() => { throw new Error('EISDIR'); })());
  const packed = pack({ diff, files: [...Object.keys(files), 'lib', 'gone.ts'], read, limit: 100_000 });
  assert.deepEqual([packed.changed, packed.leftOut, packed.passed.sort()], [4, [], ['data.json', 'icon.ts', 'old.json']]);
});

test('a small change in a big data file is read', () => {
  const read = () => '  "a": 1,\n'.repeat(5000);
  const packed = pack({ diff: '+++ b/data.json\n@@ -9 +9 @@\n-  "a": 0,\n+  "a": 1,\n', files: ['data.json'], read, limit: 100_000 });
  assert.deepEqual([packed.changed, packed.passed], [1, []]);
});
