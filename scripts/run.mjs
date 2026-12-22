// Runs a scanner and says what happened: its exit code, what it printed, whether it ran out of time.
// It never throws, so one broken scanner cannot take the others down with it.
import { spawn } from 'node:child_process';

// Scanners run code from the repository they look at (an ESLint config, a build script). None of them
// needs a key, so none of them gets one.
const SECRET_NAME = /TOKEN|SECRET|PASSWORD|API_?KEY|WEBHOOK/i;

export function childEnv(extra = {}, from = process.env) {
  return { ...Object.fromEntries(Object.entries(from).filter(([name]) => !SECRET_NAME.test(name))), ...extra };
}

const KEEP = 64 * 1024 * 1024;

/** @returns {Promise<{code: number|null, stdout: string, stderr: string, failed: string}>} */
export function run(cmd, args, { cwd, env, minutes = 5 } = {}) {
  return new Promise((resolve) => {
    // Its own process group, so that running out of time also ends what the scanner started itself.
    const group = process.platform !== 'win32';
    const child = spawn(cmd, args, { cwd, env: childEnv(env), stdio: ['ignore', 'pipe', 'pipe'], detached: group });
    const out = { stdout: [], stderr: [] };
    const size = { stdout: 0, stderr: 0 };
    let failed = '';
    const timer = setTimeout(() => {
      failed = `it was still running after ${minutes} minutes`;
      try {
        if (group) process.kill(-child.pid, 'SIGKILL');
        else child.kill();
      } catch {
        /* it ended in the meantime */
      }
    }, minutes * 60_000);
    for (const name of ['stdout', 'stderr']) {
      child[name].on('data', (chunk) => {
        size[name] += chunk.length;
        if (size[name] <= KEEP) out[name].push(chunk);
      });
    }
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ code: null, stdout: '', stderr: '', failed: err.code === 'ENOENT' ? `${cmd} is not installed here` : err.message });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      const text = (name) => Buffer.concat(out[name]).toString('utf8');
      resolve({ code, stdout: text('stdout'), stderr: text('stderr'), failed });
    });
  });
}
