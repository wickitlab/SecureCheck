// Runs claude-review.mjs as the scan workflow does, with the installed Anthropic SDK and a local
// stand-in for the API. The script turns every API error into an empty review, so without this an SDK
// bump that breaks it would pass and every review would quietly come back clean.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT = fileURLToPath(new URL('./claude-review.mjs', import.meta.url));
const FINDING = { severity: 'high', file: 'app.js', line: 2, title: 'Key in source', why: 'The key is committed.' };

// Only what the script reads, so no key, base URL or proxy of the machine running this gets in.
function env(extra) {
  const { PATH, Path, SystemRoot, HOME, USERPROFILE, TEMP, TMP, TMPDIR } = process.env;
  const kept = { PATH, Path, SystemRoot, HOME, USERPROFILE, TEMP, TMP, TMPDIR };
  return { ...Object.fromEntries(Object.entries(kept).filter(([, v]) => v !== undefined)), ...extra };
}

function review(cwd, extra) {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, [SCRIPT], { cwd, env: env(extra), timeout: 60_000 }, (err, stdout, stderr) =>
      err ? reject(new Error(`${err.message}\n${stderr}`)) : resolve({ stdout, stderr }));
  });
}

// A pull request checkout: main on origin, one commit ahead of it on the branch.
function pullRequest() {
  const root = mkdtempSync(join(tmpdir(), 'securecheck-review-'));
  const origin = join(root, 'origin');
  const work = join(root, 'work');
  const git = (...args) => execFileSync('git', args, { stdio: 'pipe' });
  const commit = (message) => {
    git('-C', work, 'add', '.');
    git('-C', work, '-c', 'user.name=ci', '-c', 'user.email=ci@example.com', '-c', 'commit.gpgsign=false',
      'commit', '-q', '-m', message);
  };
  git('init', '-q', '--bare', '-b', 'main', origin);
  git('init', '-q', '-b', 'main', work);
  git('-C', work, 'remote', 'add', 'origin', origin);
  writeFileSync(join(work, 'app.js'), 'const a = 1;\n');
  commit('base');
  git('-C', work, 'push', '-q', 'origin', 'main');
  git('-C', work, 'checkout', '-q', '-b', 'change');
  writeFileSync(join(work, 'app.js'), 'const a = 1;\nconst key = "hunter2-marker";\n');
  commit('change');
  return { root, work };
}

async function withApi(reply, run) {
  const requests = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      // SDK versions differ in the header they put the key in.
      const auth = req.headers['x-api-key'] ?? req.headers.authorization ?? '';
      requests.push({ method: req.method, path: req.url, auth, body: JSON.parse(body || '{}') });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(reply));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    return await run(`http://127.0.0.1:${server.address().port}`, requests);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

test('without a key it loads the SDK, reviews nothing and says so', async () => {
  const { stdout } = await review(tmpdir(), {});
  assert.deepEqual(JSON.parse(stdout), []);
});

test('sends the diff to the API and prints the findings it gets back', async () => {
  const { root, work } = pullRequest();
  try {
    const reply = {
      id: 'msg_1', type: 'message', role: 'assistant', model: 'claude', stop_reason: 'end_turn', stop_sequence: null,
      content: [{ type: 'text', text: JSON.stringify([FINDING]) }],
      usage: { input_tokens: 1, output_tokens: 1 },
    };
    await withApi(reply, async (url, requests) => {
      const { stdout, stderr } = await review(work, {
        ANTHROPIC_API_KEY: 'test-key', ANTHROPIC_BASE_URL: url, BASE_REF: 'main',
      });
      assert.deepEqual(JSON.parse(stdout), [FINDING], stderr);
      assert.equal(requests.length, 1);
      const [{ method, path, auth, body }] = requests;
      assert.equal(method, 'POST');
      assert.equal(path, '/v1/messages');
      assert.ok(auth.endsWith('test-key'));
      assert.ok(body.model && body.max_tokens > 0 && body.system);
      assert.match(body.messages[0].content, /\+const key = "hunter2-marker";/);
    });
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
});
