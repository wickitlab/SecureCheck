import assert from 'node:assert/strict';
import { test } from 'node:test';
import { added, crateIndexUrl, isLock, readLock, registry, takenBack } from './locks.mjs';

const npm = (packages) => JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'me' }, ...packages } });
const from = (name, version) => ({ version, resolved: `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`, integrity: `sha512-${name}${version}` });
/** What is in it, with a "!" behind everything that is not what the registry gives out under that name. */
const pins = (entries) => [...entries.values()].map((p) => `${p.kind} ${p.name}@${p.version}${p.outside ? ' !' : ''}`);

test('which files are lock files', () => {
  assert.deepEqual(['package-lock.json', 'web/pnpm-lock.yaml', 'src-tauri/Cargo.lock', 'package.json', 'x-package-lock.json', 'yarn.lock'].map(isLock), [true, true, true, false, false, false]);
});

test('npm: nested copies, scopes, aliases and links', () => {
  const lock = readLock('package-lock.json', npm({
    'node_modules/a': from('a', '1.0.0'),
    'node_modules/a/node_modules/@s/b': from('@s/b', '2.0.0'),
    'node_modules/a/node_modules/bundled': { version: '1.0.0', inBundle: true },
    'node_modules/alias': { ...from('real', '3.0.0'), name: 'real' },
    'node_modules/mine': { link: true, resolved: 'packages/mine' },
    'packages/mine': { version: '0.0.1' },
    'node_modules/git': { version: '1.0.0', resolved: 'git+ssh://git@github.com/x/git.git#abc' },
    'node_modules/lodash': from('lodahs', '4.17.21'),
    'node_modules/old': { ...from('old', '1.0.0'), version: '1.0.1' },
  }));
  assert.deepEqual(pins(lock), ['npm a@1.0.0', 'npm @s/b@2.0.0', 'npm bundled@1.0.0', 'npm real@3.0.0', 'npm git@1.0.0 !', 'npm lodash@4.17.21 !', 'npm old@1.0.1 !']);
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
  assert.deepEqual(pins(lock), ['npm @s/b@2.0.0', 'npm a@1.0.0', 'npm c@https://codeload.github.com/x/c/tar.gz/abc !']);
});

test('pnpm: a file in two parts is read to its end, one in another form not at all', () => {
  const document = (version, ...packages) => `lockfileVersion: ${version}\n\npackages:\n\n${packages.map((p) => `  ${p}:\n    resolution: {integrity: sha512-x}\n\n`).join('')}snapshots:\n\n  x@1.0.0: {}\n`;
  const read = (...documents) => pins(readLock('pnpm-lock.yaml', documents.join('---\n')));
  assert.deepEqual(read('', document("'9.0'", 'pnpm@12.0.1'), document("'9.0'", 'a@1.0.0', "'@s/b@2.0.0'")), ['npm pnpm@12.0.1', 'npm a@1.0.0', 'npm @s/b@2.0.0']);
  // Before version 9 a package from elsewhere stood under a name of its own, and would not be seen here.
  for (const other of [document("'6.0'", '/a@1.0.0', "'@codeload.github.com/x/c/tar.gz/abc'"), document('5.4', '/a/1.0.0'), document("'13.0'", 'a@1.0.0'), '{"lockfileVersion":"13.0"}']) assert.deepEqual(read(other), []);
  assert.deepEqual(read(document("'9.0'", 'a@1.0.0'), document("'13.0'", 'b@1.0.0')), []);
});

test("Cargo: crates.io, a git source, and the project's own crate", () => {
  const lock = readLock('Cargo.lock', '[[package]]\r\nname = "me"\r\nversion = "0.1.0"\r\n\r\n[[package]]\r\nname = "serde"\r\nversion = "1.0.1"\r\nsource = "registry+https://github.com/rust-lang/crates.io-index"\r\n\r\n[[package]]\r\nname = "fork"\r\nversion = "2.0.0"\r\nsource = "git+https://github.com/x/fork#abc"\r\n');
  assert.deepEqual(pins(lock), ['crate serde@1.0.1', 'crate fork@2.0.0 !']);
});

test('what an update adds, with the versions the project had before', () => {
  const before = readLock('package-lock.json', npm({ 'node_modules/a': from('a', '1.0.0'), 'node_modules/b/node_modules/a': from('a', '0.9.0'), 'node_modules/b': from('b', '1.0.0') }));
  const after = readLock('package-lock.json', npm({ 'node_modules/a': from('a', '1.1.0'), 'node_modules/b': from('b', '1.0.0'), 'node_modules/c': from('c', '3.0.0') }));
  assert.deepEqual(added(before, after).map((p) => [p.name, p.version, p.had.map((old) => old.version)]), [['a', '1.1.0', ['1.0.0', '0.9.0']], ['c', '3.0.0', []]]);
});

test('npm: a script in a package that comes inside another one is news of its own', () => {
  const inside = (more) => readLock('package-lock.json', npm({ 'node_modules/a/node_modules/b': { version: '1.0.0', inBundle: true, ...more } }));
  assert.deepEqual(added(inside(), inside({ hasInstallScript: true })).map((p) => [p.name, p.packedScript, p.had.map((old) => old.packedScript)]), [['b', true, [false]]]);
  // The registry says so for a package of its own.
  const [own] = readLock('package-lock.json', npm({ 'node_modules/c': { ...from('c', '1.0.0'), hasInstallScript: true } })).values();
  assert.equal(own.packedScript, false);
});

test('a version that was there already counts as new when it comes from somewhere else', () => {
  const evil = { version: '2.1.3', resolved: 'https://evil.test/ms-2.1.3.tgz', integrity: 'sha512-evil' };
  const before = npm({ 'node_modules/ms': from('ms', '2.1.3') });
  const news = (packages) => pins(added(readLock('package-lock.json', before), readLock('package-lock.json', npm(packages))));
  assert.deepEqual(news({ 'node_modules/ms': from('ms', '2.1.3'), 'node_modules/a/node_modules/ms': evil }), ['npm ms@2.1.3 !']);
  assert.deepEqual(news({ 'node_modules/ms': { ...from('ms', '2.1.3'), integrity: 'sha512-other' } }), ['npm ms@2.1.3']);
  // Both copies are new: the good one must not hide the other.
  const both = readLock('package-lock.json', npm({ 'node_modules/a/node_modules/ms': evil, 'node_modules/ms': from('ms', '2.1.3') }));
  assert.deepEqual(pins(both), ['npm ms@2.1.3 !', 'npm ms@2.1.3']);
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

test('a release its makers took back is something else than one nobody looks after any more', () => {
  // A star marks a version its makers advise against.
  const back = (list) => [...takenBack(Object.fromEntries(list.split(' ').map((v) => (v.endsWith('*') ? [v.slice(0, -1), { deprecated: 'why' }] : [v, {}]))))].join(' ');
  assert.equal(back('1.0.0* 2.0.0* 2.0.2*'), '', 'the whole package');
  assert.equal(back('7.1.0* 7.2.3* 8.0.0 13.0.0'), '', 'an old line');
  assert.equal(back('0.4.0* 0.4.1* 0.5.0'), '', 'an old line below 1.0.0');
  assert.equal(back('1.0.0 1.0.1* 1.0.2'), '1.0.1', 'one release, a newer one is fine');
  assert.equal(back('10.4.5* 10.5.0 13.0.0'), '10.4.5', 'an old line that got a repaired release');
  assert.equal(back('0.4.0 0.4.1* 0.5.0'), '0.4.1');
  assert.equal(back('0.0.3* 0.0.4'), '0.0.3');
  assert.equal(back('3.9.0 4.0.0*'), '4.0.0', 'back to the version before');
  assert.equal(back('3.9.0* 3.8.0* 2.5.0'), '3.9.0 3.8.0');
  assert.equal(back('1.0.0* 1.1.0-beta.1'), '', 'a trial version says nothing about the line');
  assert.equal(back('1.0.0-beta.1 1.0.0-beta.2* 1.0.0-beta.3'), '1.0.0-beta.2', 'unless there is nothing else');
});

test('what is known about a version, asked once per package', async () => {
  const { asked, registry: reg } = site({
    'https://registry.npmjs.org/%40s%2Fa': JSON.stringify({
      time: { '1.0.0': '2026-01-01T00:00:00Z' },
      versions: { '1.0.0': { scripts: { test: 'x', prepare: 'x' } }, '1.0.1': { scripts: { postinstall: 'node x.js' }, deprecated: 'use 1.0.2' }, '1.0.2': { deprecated: '' } },
    }),
    'https://index.crates.io/se/rd/serde': '{"vers":"1.0.0","pubtime":"2026-02-01T00:00:00Z"}\n{"vers":"1.1.0","yanked":true}\n{"vers":"1.0.9+spec-1.1.0"}\n{"vers":"2.0.0-rc.1"}\n',
  });
  const npmFacts = (version) => reg.facts({ kind: 'npm', name: '@s/a', version });
  assert.deepEqual(await npmFacts('1.0.0'), { published: '2026-01-01T00:00:00Z', withdrawn: '', takenBack: false, script: false });
  assert.deepEqual(await npmFacts('1.0.1'), { published: null, withdrawn: '', takenBack: true, script: true });
  assert.equal((await npmFacts('1.0.2')).takenBack, false);
  assert.match((await npmFacts('9.9.9')).withdrawn, /not on npm/);
  assert.match((await reg.facts({ kind: 'crate', name: 'serde', version: '1.1.0' })).withdrawn, /withdrawn/);
  assert.equal(await reg.latest({ kind: 'crate', name: 'serde' }), '1.0.9+spec-1.1.0');
  assert.equal(asked.length, 2);
  await assert.rejects(reg.facts({ kind: 'npm', name: 'gone', version: '1.0.0' }), /registry\.npmjs\.org answered 404 for gone/);
  // Whatever a lock file calls a package, it stays one part of the address.
  for (const kind of ['npm', 'crate']) await assert.rejects(reg.facts({ kind, name: 'a/../../b?c', version: '1.0.0' }), /answered 404/);
  assert.deepEqual(asked.slice(-2).map((url) => url.split('/').at(-1)), Array(2).fill('a%2F..%2F..%2Fb%3Fc'));
});

// The open list at osv.dev, with these reports about each version and these details about each report.
const osv = (reports, details = {}) => site({
  'https://api.osv.dev/v1/querybatch': ({ body }) => JSON.stringify({
    results: JSON.parse(body).queries.map(({ package: { name }, version }) => (reports[`${name} ${version}`] ? { vulns: reports[`${name} ${version}`].split(' ').map((id) => ({ id })) } : {})),
  }),
  ...Object.fromEntries(Object.entries(details).map(([id, more]) => [`https://api.osv.dev/v1/vulns/${id}`, JSON.stringify({ id, ...more })])),
});
const rated = (severity) => ({ database_specific: { severity } });
const pack = (name, version, ...had) => ({ kind: 'npm', name, version, had: had.map((v) => ({ kind: 'npm', name, version: v })) });

test('a report of malice is something else than a known hole', async () => {
  const { registry: reg } = osv({ 'evil 1.0.0': 'GHSA-1 MAL-2026-1', 'old 1.0.0': 'GHSA-2' });
  assert.deepEqual((await reg.malicious([pack('fine', '1.0.0'), pack('old', '1.0.0'), pack('evil', '1.0.0')])).map((p) => p.name), ['evil']);
});

test('only a serious hole counts, and only one the project did not have', async () => {
  const { asked, registry: reg } = osv(
    { 'a 1.0.0': 'GHSA-1', 'a 1.0.1': 'GHSA-1 GHSA-2', 'b 1.0.0': 'GHSA-3', 'c 1.0.0': 'GHSA-3 GHSA-4', 'd 1.0.0': 'GHSA-1' },
    { 'GHSA-1': rated('HIGH'), 'GHSA-2': rated('MODERATE'), 'GHSA-3': rated('LOW'), 'GHSA-4': rated('CRITICAL') },
  );
  const holes = async (...packages) => (await reg.newHoles(packages)).map((p) => `${p.name} ${p.hole}`);
  assert.deepEqual(await holes(pack('a', '1.0.1', '1.0.0'), pack('b', '1.0.0'), pack('fine', '1.0.0')), []);
  assert.ok(!asked.some((url) => url.endsWith('GHSA-1')), 'nobody has to look up a hole that was there before');
  assert.deepEqual(await holes(pack('a', '1.0.1'), pack('c', '1.0.0', '0.9.0'), pack('d', '1.0.0')), ['a GHSA-1, high', 'c GHSA-4, critical', 'd GHSA-1, high']);
});

test('what the project had from elsewhere, or without a version, does not make a hole an old one', async () => {
  const sent = [];
  const { registry: reg } = site({
    'https://api.osv.dev/v1/querybatch': ({ body }) => (sent.push(body), JSON.stringify({ results: JSON.parse(body).queries.map(() => ({ vulns: [{ id: 'GHSA-1' }] })) })),
    'https://api.osv.dev/v1/vulns/GHSA-1': JSON.stringify({ id: 'GHSA-1', ...rated('HIGH') }),
  });
  const had = [{ kind: 'npm', name: 'a', version: 'https://codeload.github.com/o/private/tar.gz/abc', outside: true }, { kind: 'npm', name: 'a' }];
  assert.deepEqual((await reg.newHoles([{ ...pack('a', '1.0.1'), had }])).map((p) => p.hole), ['GHSA-1, high']);
  assert.deepEqual(JSON.parse(sent[0]).queries.map((q) => q.version), ['1.0.1']);
});

test('a hole without a rating counts, unless its twin has one or it is only a remark', async () => {
  const { registry: reg } = osv(
    { 'twin 1.0.0': 'GHSA-1 RUSTSEC-1', 'alone 1.0.0': 'RUSTSEC-1', 'remark 1.0.0': 'RUSTSEC-2', 'unrated 1.0.0': 'RUSTSEC-3 X-3', 'strange 1.0.0': 'GHSA-9' },
    {
      'GHSA-1': rated('MODERATE'), 'RUSTSEC-1': { aliases: ['CVE-1', 'GHSA-1'], affected: [{ database_specific: {} }] },
      'RUSTSEC-2': { affected: [{ database_specific: { informational: 'unmaintained' } }] }, 'RUSTSEC-3': { aliases: ['X-3'] }, 'X-3': { aliases: ['RUSTSEC-3'] },
      // An answer in another form says nothing about how serious it is.
      'GHSA-9': { id: undefined, message: 'moved' },
    },
  );
  const found = await reg.newHoles(['twin', 'alone', 'remark', 'unrated', 'strange'].map((name) => pack(name, '1.0.0')));
  assert.deepEqual(found.map((p) => `${p.name} ${p.hole}`), ['alone RUSTSEC-1, not rated', 'unrated RUSTSEC-3, not rated', 'strange GHSA-9, not rated']);
});

test('an answer that comes in parts is read to the end', async () => {
  const parts = { '': { next_page_token: 'b' }, b: { vulns: [{ id: 'GHSA-1' }], next_page_token: 'c' }, c: { vulns: [{ id: 'MAL-1' }] } };
  const { asked, registry: reg } = site({
    'https://api.osv.dev/v1/querybatch': ({ body }) => JSON.stringify({ results: JSON.parse(body).queries.map((q) => (q.package.name === 'long' ? parts[q.page_token ?? ''] : {})) }),
  });
  assert.deepEqual((await reg.malicious([pack('long', '1.0.0'), pack('fine', '1.0.0')])).map((p) => p.name), ['long']);
  assert.equal(asked.length, 3);
});

test('a list that cannot be read is an error, not an empty answer', async () => {
  const { registry: reg } = osv({ 'a 1.0.0': 'GHSA-1' });
  await assert.rejects(reg.newHoles([pack('a', '1.0.0')]), /api\.osv\.dev answered 404 for v1\/vulns\/GHSA-1/);
  for (const what of ['malicious', 'newHoles']) await assert.rejects(site({}).registry[what]([pack('a', '1.0.0')]), /api\.osv\.dev answered 404/);
});
