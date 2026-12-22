import assert from 'node:assert/strict';
import { test } from 'node:test';
import { childEnv, run } from './run.mjs';

const node = (code) => run(process.execPath, ['-e', code]);

test('the exit code and both outputs come back', async () => {
  const done = await node('console.log("out"); console.error("err"); process.exit(3)');
  assert.deepEqual([done.code, done.stdout.trim(), done.stderr.trim(), done.failed], [3, 'out', 'err', '']);
});

test('a program that is missing, or that never ends, is a reason and not a crash', async () => {
  assert.match((await run('no-such-program-here', [])).failed, /not installed/);
  const slow = await run(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { minutes: 0.01 });
  assert.match(slow.failed, /still running/);
});

test('no scanner gets to see a token or a key', () => {
  const env = childEnv({ MINE: '1' }, { PATH: '/bin', GITHUB_TOKEN: 'a', ACTIONS_RUNTIME_TOKEN: 'b', ANTHROPIC_API_KEY: 'c', DISCORD_WEBHOOK_URL: 'd', DB_PASSWORD: 'e', MY_SECRET: 'f' });
  assert.deepEqual(env, { PATH: '/bin', MINE: '1' });
});
