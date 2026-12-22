import assert from 'node:assert/strict';
import { test } from 'node:test';
import { added, crateIndexUrl, isLock, readLock, registry } from './locks.mjs';

const npm = (packages) => JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'me' }, ...packages } });
const from = (name, version) => ({ version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz` });
const keys = (lock) => [...lock.keys()];

test('which files are lock files', () => {
  assert.deepEqual(['package-lock.json', 'web/pnpm-lock.yaml', 'src-tauri/Cargo.lock', 'package.json', 'x-package-lock.json', 'yarn.lock'].map(isLock), [true, true, true, false, false, false]);
});

test('npm: nested copies, scopes, aliases and links', () => {
  const lock = readLock('package-lock.json', npm({
    'node_modules/a': from('a', '1.0.0'),
    'node_modules/a/node_modules/@s/b': { version: '2.0.0' },
    'node_modules/alias': { ...from('real', '3.0.0'), name: 'real', hasInstallScript: true },
    'node_modules/mine': { link: true, resolved: 'packages/mine' },
    'packages/mine': { version: '0.0.1' },
    'node_modules/git': { version: '1.0.0', resolved: 'git+ssh://git@github.com/x/git.git#abc' },
  }));
  assert.deepEqual(keys(lock), ['npm a@1.0.0', 'npm @s/b@2.0.0', 'npm real@3.0.0', 'npm git@1.0.0']);
  assert.deepEqual([lock.get('npm real@3.0.0').script, lock.get('npm git@1.0.0').outside, lock.get('npm @s/b@2.0.0').outside], [true, true, false]);
});

test('pnpm: only the packages part, and what does not come from npm', () => {
  const lock = readLock('pnpm-lock.yaml', `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  '@s/b@2.0.0':
    resolution: {integrity: sha512-x}
    engines: {node: '>=18'}

  a@1.0.0:
    resolution: {integrity: sha512-y}

  c@https://codeload.github.com/x/c/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/x/c/tar.gz/abc}
    version: 1.2.3

snapshots:

  a@1.0.0(b@2.0.0):
    dependencies: {}
`);
  assert.deepEqual([...lock.values()].map((p) => [p.name, p.version, p.outside]).slice(0, 2), [['@s/b', '2.0.0', false], ['a', '1.0.0', false]]);
  assert.equal(lock.size, 3);
  assert.equal([...lock.values()][2].outside, true);
});

test("Cargo: crates.io, a git source, and the project's own crate", () => {
  const lock = readLock('Cargo.lock', '[[package]]\r\nname = "me"\r\nversion = "0.1.0"\r\n\r\n[[package]]\r\nname = "serde"\r\nversion = "1.0.1"\r\nsource = "registry+https://github.com/rust-lang/crates.io-index"\r\n\r\n[[package]]\r\nname = "fork"\r\nversion = "2.0.0"\r\nsource = "git+https://github.com/x/fork#abc"\r\n');
  assert.deepEqual([...lock.values()].map((p) => [p.name, p.outside]), [['serde', false], ['fork', true]]);
});

test('what an update adds, and an install script that was not there before', () => {
  const before = readLock('package-lock.json', npm({ 'node_modules/a': from('a', '1.0.0'), 'node_modules/build': { ...from('build', '1.0.0'), hasInstallScript: true } }));
  const after = readLock('package-lock.json', npm({ 'node_modules/a': { ...from('a', '1.1.0'), hasInstallScript: true }, 'node_modules/build': { ...from('build', '1.0.1'), hasInstallScript: true } }));
  assert.deepEqual(added(before, after).map((p) => [p.name, p.version, p.newScript]), [['a', '1.1.0', true], ['build', '1.0.1', false]]);
});

test('where crates.io keeps a crate', () => {
  assert.deepEqual(['a', 'ab', 'abc', 'Serde_json'].map((n) => crateIndexUrl(n).split('.io/')[1]), ['1/a', '2/ab', '3/a/abc', 'se/rd/serde_json']);
});

const site = (pages) => {
  const asked = [];
  const fetch = async (url, options) => {
    asked.push(url);
    const page = pages[url];
    return page === undefined ? new Response('', { status: 404 }) : new Response(typeof page === 'function' ? page(options) : page);
  };
  return { asked, registry: registry({ fetch, wait: 1 }) };
};

test('when a version came out, asked once per package', async () => {
  const { asked, registry: reg } = site({
    'https://registry.npmjs.org/@s%2fa': JSON.stringify({ time: { '1.0.0': '2026-01-01T00:00:00Z' }, versions: { '1.0.0': {}, '1.0.1': {} } }),
    'https://index.crates.io/se/rd/serde': '{"vers":"1.0.0","pubtime":"2026-02-01T00:00:00Z"}\n{"vers":"1.1.0","yanked":true}\n{"vers":"2.0.0-rc.1"}\n',
  });
  const npmFacts = (version) => reg.facts({ kind: 'npm', name: '@s/a', version });
  assert.deepEqual(await npmFacts('1.0.0'), { published: '2026-01-01T00:00:00Z', withdrawn: '' });
  assert.deepEqual(await npmFacts('1.0.1'), { published: null, withdrawn: '' });
  assert.match((await npmFacts('9.9.9')).withdrawn, /not on npm/);
  assert.match((await reg.facts({ kind: 'crate', name: 'serde', version: '1.1.0' })).withdrawn, /withdrawn/);
  assert.equal(await reg.latest({ kind: 'crate', name: 'serde' }), '1.0.0');
  assert.equal(asked.length, 2);
  await assert.rejects(reg.facts({ kind: 'npm', name: 'gone', version: '1.0.0' }), /registry\.npmjs\.org answered 404 for gone/);
});

test('only a report of malice counts, not every known hole', async () => {
  const { registry: reg } = site({
    'https://api.osv.dev/v1/querybatch': ({ body }) => JSON.stringify({
      results: JSON.parse(body).queries.map((q) => (q.package.name === 'evil' ? { vulns: [{ id: 'GHSA-1' }, { id: 'MAL-2026-1' }] } : q.package.name === 'old' ? { vulns: [{ id: 'GHSA-2' }] } : {})),
    }),
  });
  const p = (name) => ({ kind: 'npm', name, version: '1.0.0' });
  assert.deepEqual((await reg.malicious([p('fine'), p('old'), p('evil')])).map((x) => x.name), ['evil']);
});
