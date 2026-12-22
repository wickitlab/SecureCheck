import assert from 'node:assert/strict';
import { test } from 'node:test';
import { messageOf, occasion, send } from './discord.mjs';

const alarm = (n, over) => ({ kind: 'key', title: `Key in a${n}.js:1`, text: 'Stripe key.', ...over });
const base = { alarms: [alarm(1)], failed: true, failOn: 'auto', repo: 'o/shop', event: 'schedule', payload: {}, runUrl: 'https://github.com/o/shop/actions/runs/1' };

test('a run that needs nobody sends nothing', () => {
  assert.equal(messageOf({ ...base, alarms: [], failed: false }), null);
});

test('the message names the repository, what is wrong and where to look', () => {
  const [embed] = messageOf(base).embeds;
  assert.equal(embed.title, 'shop: one thing needs you');
  assert.equal(embed.url, base.runUrl);
  assert.equal(embed.description, '**Key in a1.js:1**\nStripe key.');
  assert.equal(embed.footer.text, 'Weekly scan');
});

test('it stays inside what Discord accepts, and says what it left out', () => {
  const alarms = Array.from({ length: 40 }, (_, i) => alarm(i, { text: 'x'.repeat(2000) }));
  const [embed] = messageOf({ ...base, alarms }).embeds;
  assert.ok(embed.description.length < 4096);
  assert.match(embed.description, /And 32 more/);
});

test('nothing in it can ping anybody or pass for formatting', () => {
  const message = messageOf({ ...base, alarms: [alarm(1, { title: '@everyone [x](http://evil)', text: '**bold**' })] });
  assert.deepEqual(message.allowed_mentions, { parse: [] });
  assert.ok(message.embeds[0].description.includes('\\[x\\](http://evil)'));
  assert.ok(message.embeds[0].description.includes('\\*\\*bold'));
});

test('a run that is red because of a severity says so', () => {
  const [embed] = messageOf({ ...base, alarms: [], failOn: 'high' }).embeds;
  assert.equal(embed.title, 'shop: the scan is red');
  assert.match(embed.description, /`fail-on` setting \(high\)/);
});

test('which run it was', () => {
  assert.equal(occasion('pull_request', { pull_request: { number: 5, title: 'Add x' } }), 'Pull request #5: Add x');
  assert.equal(occasion('push', { head_commit: { message: 'first\n\nsecond' } }), 'Push: first');
  assert.equal(occasion('push', {}), 'Push: ');
});

test('an error never repeats the address', async () => {
  await assert.rejects(send('https://discord.test/very-secret', {}, async () => new Response('', { status: 404 })), (err) => {
    assert.equal(err.message, 'Discord answered 404');
    return true;
  });
});
