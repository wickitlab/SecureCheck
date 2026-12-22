// Runs reader.mjs the way the action does, with the installed Anthropic SDK and a local stand-in for
// the API. Without this, an SDK update that breaks it would only show up as a review that never works.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { reasonOf, turn } from './reader.mjs';

const SCRIPT = fileURLToPath(new URL('./reader.mjs', import.meta.url));
const finding = (over) => ({ file: 'src/app.js', line: 2, severity: 'high', category: 'access', title: 'Anyone can delete', how: 'A guest sends an id.', stands: true, doubt: '', ...over });

/** One answer of the API, as the event stream it sends. */
function stream(findings, { stop = 'end_turn', text = JSON.stringify({ findings }) } = {}) {
  const usage = { input_tokens: 10, cache_creation_input_tokens: 1000, cache_read_input_tokens: 0, output_tokens: 1 };
  const events = [
    { type: 'message_start', message: { id: 'msg_1', type: 'message', role: 'assistant', model: 'claude-sonnet-5-6', content: [], stop_reason: null, stop_sequence: null, usage } },
    { type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '', signature: '' } },
    { type: 'content_block_stop', index: 0 },
    { type: 'content_block_start', index: 1, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text } },
    { type: 'content_block_stop', index: 1 },
    { type: 'message_delta', delta: { stop_reason: stop, stop_sequence: null }, usage: { output_tokens: 200 } },
    { type: 'message_stop' },
  ];
  return { type: 'text/event-stream', body: events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('') };
}

const refuse = (status, message) => ({ status, type: 'application/json', body: JSON.stringify({ type: 'error', error: { type: 'x', message } }) });

/** A repository with one commit from long ago and one from today, and a scan that left its results. */
function repository(t, file, text) {
  const dir = mkdtempSync(join(tmpdir(), 'reader-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const root = join(dir, 'repo');
  const work = join(dir, 'work');
  mkdirSync(join(root, 'src'), { recursive: true });
  mkdirSync(work);
  const commit = (file, text, date) => {
    writeFileSync(join(root, file), text);
    const env = { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date };
    const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], { cwd: root, env, stdio: 'ignore' });
    if (file === 'README.md') git('init', '-q', '-b', 'main');
    git('add', '.');
    git('commit', '-qm', file);
  };
  commit('README.md', 'x\n', '2026-01-01T00:00:00Z');
  commit(file, text, new Date().toISOString());
  return { root, work };
}

async function review(t, answers, [file, text] = ['src/app.js', 'const a = 1;\nremove(id);\n']) {
  const { root, work } = repository(t, file, text);
  writeFileSync(join(work, 'results.json'), JSON.stringify({ event: 'schedule', checks: [] }));
  const asked = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const path = req.url.split('?')[0];
      if (path.endsWith('/count_tokens')) return res.writeHead(200, { 'content-type': 'application/json' }).end('{"input_tokens":1000}');
      asked.push({ ...JSON.parse(body), beta: req.headers['anthropic-beta'] });
      const answer = answers[Math.min(asked.length, answers.length) - 1];
      res.writeHead(answer.status ?? 200, { 'content-type': answer.type, 'retry-after-ms': '1' }).end(answer.body);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const { PATH, Path, SystemRoot, HOME, USERPROFILE, TEMP, TMP } = process.env;
  const env = Object.fromEntries(Object.entries({ PATH, Path, SystemRoot, HOME, USERPROFILE, TEMP, TMP }).filter(([, v]) => v !== undefined));
  const log = await new Promise((resolve, reject) => {
    execFile(process.execPath, [SCRIPT], {
      timeout: 60_000,
      env: { ...env, WORK: work, GITHUB_WORKSPACE: root, GITHUB_WORKFLOW_REF: 'o/r/.github/workflows/security.yml@refs/heads/main', ANTHROPIC_API_KEY: 'test', ANTHROPIC_BASE_URL: `http://127.0.0.1:${server.address().port}` },
    }, (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}`)) : resolve(stdout)));
  });
  const [check] = JSON.parse(readFileSync(join(work, 'results.json'), 'utf8')).checks;
  return { check, log, asked };
}

test('two passes over the same text, and only what survives the second is reported', async (t) => {
  const { check, log, asked } = await review(t, [
    stream([finding(), finding({ title: 'Wrong' }), finding({ file: 'src/invented.js' }), finding({ line: 900 })]),
    stream([finding(), finding({ title: 'Wrong', stands: false, doubt: 'The caller checks it.' })]),
  ]);
  assert.equal(check.state, 'found');
  assert.deepEqual(check.findings.map((f) => [f.text, f.file, f.line, f.severity]), [['Anyone can delete', 'src/app.js', 2, 'high']]);
  assert.equal(asked.length, 2);
  const [first, second] = asked;
  // The same start, or the second pass pays for the code again.
  assert.deepEqual(second.messages[0].content[0], first.messages[0].content[0]);
  assert.deepEqual([second.system, second.output_config], [first.system, first.output_config]);
  assert.deepEqual(first.messages[0].content[0].cache_control, { type: 'ephemeral' });
  assert.match(first.messages[0].content[0].text, /^2 \+ remove\(id\);$/m);
  assert.ok(second.messages[0].content[1].text.includes('Wrong') && !second.messages[0].content[1].text.includes('invented'));
  assert.deepEqual([first.model, first.fallbacks, first.beta], ['claude-sonnet-5-6', 'default', 'server-side-fallback-2026-07-01']);
  // The log is public in a public repository.
  assert.match(log, /1 found \(1 changed files and 0 around them, \$0\.01\)/);
  assert.ok(!log.includes('Anyone'));
});

test('nothing found is one pass and a clean result', async (t) => {
  const { check, asked } = await review(t, [stream([])]);
  assert.deepEqual([check.state, asked.length], ['clean', 1]);
});

test('an answer nobody can use is "could not look", never "nothing found"', async (t) => {
  const cases = [
    [[stream([], { stop: 'refusal', text: '' })], /declined/],
    [[stream([], { stop: 'max_tokens', text: '{"findings":[' })], /cut off/],
    [[stream([], { text: 'not json' })], /./],
    [[refuse(401, 'invalid x-api-key')], /key was not accepted/],
    [[refuse(400, 'Your credit balance is too low to access the API.')], /no credit left/],
  ];
  await Promise.all(cases.map(async ([answers, why]) => {
    const { check } = await review(t, answers);
    assert.equal(check.state, 'blind');
    assert.match(check.why, why);
  }));
});

test('an answer in the wrong form gets one more try', async (t) => {
  const bad = stream([], { stop: 'schema_enforcement_failed', text: '' });
  assert.equal((await review(t, [bad, stream([])])).check.state, 'clean');
  const { check, asked } = await review(t, [bad]);
  assert.deepEqual([check.state, asked.length], ['blind', 2]);
});

test('no code changed: nothing is sent', async (t) => {
  const { check, asked } = await review(t, [stream([])], ['CHANGELOG.md', 'words\n']);
  assert.deepEqual([check.state, check.why, asked.length], ['skipped', 'no code changed', 0]);
});

test('every change is read once: in its pull request, or on the weekly run', () => {
  const inPulls = 'on:\n  push:\n    branches: [main]\n  pull_request:\n  schedule:\n';
  const weekly = 'on:\n  schedule:\n    - cron: "0 6 * * 1"\n  workflow_dispatch:\n';
  const reads = (event, caller, author) => turn({ event, caller, author }) === '';
  assert.deepEqual([reads('pull_request', inPulls), reads('push', inPulls), reads('schedule', inPulls)], [true, false, false]);
  assert.deepEqual([reads('push', weekly), reads('schedule', weekly), reads('workflow_dispatch', inPulls)], [false, true, true]);
  assert.equal(reads('schedule', 'on: [push, pull_request]\n'), false);
  assert.equal(reads('schedule', 'on:\n  schedule:\n# not in a pull_request here\n'), true);
  assert.equal(reads('pull_request', inPulls, 'dependabot[bot]'), false);
});

test('an API error becomes a reason somebody can act on', () => {
  assert.equal(reasonOf(Object.assign(new Error('x'), { status: 529 })), 'the API was too busy (529)');
  assert.equal(reasonOf(new Error('one\ntwo')), 'one');
});
