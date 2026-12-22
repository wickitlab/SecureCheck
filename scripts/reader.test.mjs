// Runs reader.mjs the way the action does, with the installed Anthropic SDK and a local stand-in for
// the API. Without this, an SDK update that breaks it would only show up as a review that never works.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { reasonOf } from './reader.mjs';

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

/** A repository with one commit from long ago and one from today, and the first of them to compare with. */
function repository(t, files, before) {
  const dir = mkdtempSync(join(tmpdir(), 'reader-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const root = join(dir, 'repo');
  const work = join(dir, 'work');
  mkdirSync(join(root, 'src'), { recursive: true });
  mkdirSync(work);
  const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], { cwd: root, encoding: 'utf8' });
  const commit = (all) => {
    for (const [file, text] of Object.entries(all)) {
      if (text === null) rmSync(join(root, file));
      else if (typeof text.link === 'string') symlinkSync(text.link, join(root, file));
      else writeFileSync(join(root, file), text);
    }
    git('add', '.');
    git('commit', '-qm', 'x');
    return git('rev-parse', 'HEAD').trim();
  };
  git('init', '-q', '-b', 'main');
  const base = commit({ 'README.md': 'x\n', ...before });
  commit(files);
  return { root, work, base };
}

async function review(t, answers, { files = { 'src/app.js': 'const a = 1;\nremove(id);\n' }, before = {}, results = {}, tokens = () => 1000 } = {}) {
  const { root, work, base } = repository(t, files, before);
  writeFileSync(join(work, 'results.json'), JSON.stringify({ full: true, range: { base }, checks: [], ...results }));
  const asked = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const path = req.url.split('?')[0];
      if (path.endsWith('/count_tokens')) return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ input_tokens: tokens(body) }));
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
      env: { ...env, WORK: work, GITHUB_WORKSPACE: root, ANTHROPIC_API_KEY: 'test', ANTHROPIC_BASE_URL: `http://127.0.0.1:${server.address().port}` },
    }, (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}`)) : resolve(stdout)));
  });
  const [check] = JSON.parse(readFileSync(join(work, 'results.json'), 'utf8')).checks;
  return { check, log, asked };
}

test('two passes over the same text, and only what survives the second is reported', async (t) => {
  const { check, log, asked } = await review(t, [
    stream([finding(), finding({ title: 'Wrong' }), finding({ file: 'src/invented.js' })]),
    stream([finding({ file: './src/app.js', line: 900 }), finding({ title: 'Wrong', stands: false, doubt: 'The caller checks it.' })]),
  ]);
  assert.equal(check.state, 'found');
  // A line number that is off is put back into the file. The file has three: the last one is empty.
  assert.deepEqual(check.findings.map((f) => [f.text, f.file, f.line, f.severity]), [['Anyone can delete', 'src/app.js', 3, 'high']]);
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

test('nothing is sent when no code changed, on a push, or when it is not clear what changed', async (t) => {
  const cases = [
    [{ files: { 'CHANGELOG.md': 'words\n' } }, 'skipped', /^no code changed$/],
    [{ results: { full: false } }, 'skipped', /^it reads on the scheduled run/],
    [{ results: { range: { error: 'it is not clear what changed' } } }, 'blind', /^it is not clear what changed$/],
  ];
  await Promise.all(cases.map(async ([how, state, why]) => {
    const { check, asked } = await review(t, [stream([])], how);
    assert.deepEqual([check.state, asked.length], [state, 0]);
    assert.match(check.why, why);
  }));
});

// Every file counts for 100,000 tokens here, so each of them takes a round of its own.
const big = (n) => ({
  files: Object.fromEntries(Array.from({ length: n }, (_, i) => [`src/f${i}.js`, `run(${i});\n`])),
  tokens: (body) => 100_000 * JSON.parse(body).messages[0].content.match(/<file path/g).length,
});

test('a week that is too much for one round is read in several', async (t) => {
  const { check, asked } = await review(t, [stream([])], big(3));
  assert.deepEqual([check.state, asked.length], ['clean', 3]);
  assert.match(check.note, /^3 changed files and 0 around them/);
  const seen = asked.map((a) => a.messages[0].content[0].text.match(/<file path="([^"]+)">/)[1]);
  assert.deepEqual(seen.sort(), ['src/f0.js', 'src/f1.js', 'src/f2.js']);
});

test('what was not read is said, and what was found before that is kept', async (t) => {
  const found = [stream([finding({ file: 'src/f0.js', line: 1 })]), stream([finding({ file: 'src/f0.js', line: 1 })])];
  const [much, broken] = await Promise.all([
    review(t, [...found, stream([])], big(6)),
    review(t, [...found, refuse(400, 'You have reached your specified API usage limits. You will regain access on 2027-01-01.')], big(2)),
  ]);
  assert.deepEqual([much.check.state, much.check.count, much.check.findings[0].file], ['blind', 1, 'src/f0.js']);
  assert.equal(much.check.why, 'too much for one run. Not read: src/f4.js, src/f5.js');
  assert.deepEqual(much.check.unread, ['src/f4.js', 'src/f5.js']);
  assert.deepEqual([broken.check.state, broken.check.count, broken.check.why], ['blind', 1, 'the API account has reached its spending limit']);
});

const sent = (asked) => asked.map((a) => a.messages[0].content[0].text).join('');

test('a file that was deleted, moved, or that git takes for binary is read as well', async (t) => {
  const guard = 'export function guard(user) {\n  if (!user.admin) throw new Error();\n  return user;\n}\n';
  const { check, asked } = await review(t, [stream([])], {
    before: { 'src/login.js': 'requireLogin();\n', 'src/guard.js': guard, 'src/old.ps1': 'Remove-Everything\n' },
    files: {
      'src/login.js': null, 'src/guard.js': null, 'src/unused.js': guard, 'src/old.ps1': null,
      '.gitattributes': '*.js -diff\n',
      'src/hidden.js': 'eval(input);\n',
      'src/deploy.ps1': Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('Invoke-Expression $args[0]\r\n', 'utf16le')]),
      'src/odd.py': 'print(1) # \0\nrun(input())\n',
      'src/photo.dat': Buffer.from(Array.from({ length: 5000 }, (_, i) => (i * 7919) % 256)),
      'src/clip.ts': Buffer.from(Array.from({ length: 5000 }, (_, i) => (i * 7919) % 256)),
    },
  });
  const text = sent(asked);
  assert.match(text, /<file path="src\/login\.js" gone="yes">\n0 - requireLogin\(\);\n<\/file>/);
  assert.match(text, /<file path="src\/unused\.js" was="src\/guard\.js">\n1   export function guard/);
  assert.match(text, /<file path="src\/hidden\.js">\n1 \+ eval\(input\);/);
  assert.match(text, /<file path="src\/deploy\.ps1">\n1 \+ Invoke-Expression \$args\[0\]\n/);
  assert.match(text, /^2 \+ run\(input\(\)\)$/m);
  assert.match(text, /<file path="src\/old\.ps1" gone="yes">/);
  assert.ok(!text.includes('photo.dat') && !text.includes('clip.ts'));
  assert.equal(check.state, 'clean');
  assert.match(check.note, /^6 changed files and 0 around them, \$0\.00\. Not read, or not all of it: src\/clip\.ts$/);
  assert.deepEqual(check.unread, ['src/clip.ts']);
});

test('what surrounds a change makes room for the change', async (t) => {
  // On its own the file fits just so. With the one it imports it does not.
  const { check, asked } = await review(t, [stream([])], {
    before: { 'src/lib.js': `export const a = 1;\n${'// words\n'.repeat(2000)}` },
    files: { 'src/big.js': `import { a } from './lib.js';\n${'use(a);\n'.repeat(28_000)}` },
    tokens: (body) => Math.round(JSON.parse(body).messages[0].content.length / 2.98),
  });
  assert.deepEqual([check.state, asked.length], ['clean', 1]);
  assert.match(check.note, /^1 changed files and 0 around them/);
});

test('a link that leads out of the repository is not followed', async (t) => {
  const outside = join(mkdtempSync(join(tmpdir(), 'outside-')), 'secret.js');
  t.after(() => rmSync(join(outside, '..'), { recursive: true, force: true }));
  writeFileSync(outside, 'secret();\n');
  let done;
  try {
    done = await review(t, [stream([])], { files: { 'src/app.js': 'fine();\n', 'src/link.js': { link: outside } } });
  } catch (err) {
    if (err.code === 'EPERM') return t.skip('this system does not let everybody make links');
    throw err;
  }
  assert.match(done.check.note, /^1 changed files/);
  assert.ok(!JSON.stringify(done.asked).includes('secret'));
});

test('an API error becomes a reason somebody can act on', () => {
  assert.equal(reasonOf(Object.assign(new Error('x'), { status: 529 })), 'the API was too busy (529)');
  const spent = 'You have reached your API usage limits: your organization has crossed its monthly API usage threshold';
  assert.equal(reasonOf(Object.assign(new Error('x'), { status: 429, error: { error: { message: spent } } })), 'the API account has reached its spending limit');
  assert.equal(reasonOf(new Error('one\ntwo')), 'one');
});
