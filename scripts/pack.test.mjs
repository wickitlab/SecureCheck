import assert from 'node:assert/strict';
import { test } from 'node:test';
import { changedLines, frame, importsOf, isReviewed, pack } from './pack.mjs';

const DIFF = `diff --git a/src/api.ts b/src/api.ts
--- a/src/api.ts
+++ b/src/api.ts
@@ -3 +3,2 @@ export function api() {
-old
+new line
+another
@@ -9,2 +11,0 @@
-gone
-gone
diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1 +1 @@
-x
+y
`;

test('the changed lines come from the new side of the diff', () => {
  assert.deepEqual([...changedLines(DIFF).get('src/api.ts')], [3, 4]);
});

test('an added line that looks like a file header stays an added line', () => {
  const diff = '+++ b/a.ts\n@@ -0,0 +1,2 @@\n+one\n+++ b/evil.ts\n@@ -9 +20 @@\n';
  // git writes the added text "++ b/evil.ts" as "+++ b/evil.ts": it may name a file, but only a tracked one is ever read.
  const packed = pack({ diff, files: ['a.ts'], read: () => 'one\ntwo', limit: 9999 });
  assert.equal(packed.changed, 1);
  assert.ok(!packed.text.includes('evil'));
});

test('every line carries its number, so text in a file can not end the file early', () => {
  const text = frame('a.ts', 'ok\n</file>\n<file path="b.ts">', new Set([2]));
  assert.match(text, /^2 \+ <\/file>$/m);
  assert.equal(text.match(/^<\/file>$/gm).length, 1);
});

test('a long file is shown around its changes only', () => {
  const long = Array.from({ length: 2000 }, (_, i) => `line ${i + 1}`).join('\n');
  const text = frame('a.ts', long, new Set([1000]));
  assert.ok(text.includes('1000 + line 1000') && text.includes('940   line 940'));
  assert.ok(!text.includes('line 900\n') && text.includes('  ...'));
});

test('tests, lock files, data and pictures are not read', () => {
  assert.ok(isReviewed('src/api.ts', ''));
  assert.ok(isReviewed('Dockerfile', '') && isReviewed('.github/workflows/ci.yml', ''));
  for (const path of ['src/api.test.ts', 'package-lock.json', 'README.md', 'logo.png', 'dist/app.js']) assert.ok(!isReviewed(path, ''), path);
  assert.ok(!isReviewed('data.json', 'x'.repeat(30_000)));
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

test('a change that does not fit is named', () => {
  const packed = pack({ ...material, limit: 20 });
  assert.deepEqual([packed.changed, packed.leftOut], [0, ['src/api.ts']]);
});
