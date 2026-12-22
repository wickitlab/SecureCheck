import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { PROGRAMS, download, installProgram } from './tools.mjs';

const answer = (body, status = 200) => async () => new Response(body, { status });

test('a download that is not the pinned file is never unpacked', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'tools-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await assert.rejects(installProgram('gitleaks', dir, { fetch: answer('something else') }), /not the file that was pinned/);
});

test('a download is tried again, and gives up with the status it got', async () => {
  let calls = 0;
  const flaky = async () => (++calls < 3 ? new Response('', { status: 503 }) : new Response('file'));
  assert.equal((await download('https://example.com/a', { fetch: flaky, wait: 1 })).toString(), 'file');
  await assert.rejects(download('https://example.com/a', { fetch: answer('', 404), wait: 1 }), /404/);
});

test('every program has a version, a full checksum and an https address that names the version', () => {
  for (const { version, sha256, url } of Object.values(PROGRAMS)) {
    assert.match(sha256, /^[0-9a-f]{64}$/);
    assert.match(url(version), /^https:\/\/github\.com\//);
    assert.ok(url(version).includes(version));
  }
});
