import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ask, each, github } from './web.mjs';

const answers = (...list) => {
  const seen = [];
  const fetch = async (url, options) => {
    seen.push({ url, ...options });
    const next = list[Math.min(seen.length, list.length) - 1];
    if (next instanceof Error) throw next;
    return new Response(next.body ?? '{}', next);
  };
  return { fetch, seen };
};

test('a stumble is tried again, a clear answer is not', async () => {
  const flaky = answers(new Error('reset'), { status: 503 }, { status: 200 });
  assert.equal((await ask('https://a.test/x', { ...flaky, wait: 1 })).status, 200);
  assert.equal(flaky.seen.length, 3);
  const no = answers({ status: 404 });
  assert.equal((await ask('https://a.test/x', { ...no, wait: 1 })).status, 404);
  assert.equal(no.seen.length, 1);
});

test('giving up names the server and the reason, not the address', async () => {
  const down = answers(Object.assign(new Error('fetch failed'), { cause: { code: 'ECONNRESET' } }));
  await assert.rejects(ask('https://a.test/secret-path', { ...down, wait: 1 }), { message: 'a.test could not be reached (ECONNRESET)' });
});

test("GitHub's no becomes an error with its status and words", async () => {
  const { fetch } = answers({ status: 403, body: '{"message":"Resource not accessible by integration"}' });
  await assert.rejects(github({ token: 't', fetch }).get('/x'), (err) => err.status === 403 && /not accessible/.test(err.message));
});

test('a list is read to its last page, with the token on every request', async () => {
  const { fetch, seen } = answers({ body: '[1,2]', headers: { link: '<https://api.test/x?page=2>; rel="next"' } }, { body: '[3]' });
  assert.deepEqual(await github({ token: 't', api: 'https://api.test', fetch }).all('/x'), [1, 2, 3]);
  assert.deepEqual(seen.map((s) => [s.url, s.headers.authorization]), [['https://api.test/x', 'Bearer t'], ['https://api.test/x?page=2', 'Bearer t']]);
});

test('each keeps the order and the limit', async () => {
  let busy = 0;
  let most = 0;
  const done = await each([5, 1, 3, 2], async (n) => {
    most = Math.max(most, ++busy);
    await new Promise((resolve) => setTimeout(resolve, n));
    busy--;
    return n * 2;
  }, 2);
  assert.deepEqual(done, [10, 2, 6, 4]);
  assert.equal(most, 2);
});
