// Puts the scanners in place. Versions are pinned here and in tools/, and a downloaded program only
// runs when its checksum is the one written down below. What cannot be installed is reported by the
// check that needed it, instead of stopping the rest.
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { run } from './run.mjs';
import { lastLine } from './parse.mjs';
import { ask } from './web.mjs';

// The checksum is the one GitHub lists for the release file:
//   gh api repos/<repo>/releases/tags/v<version> --jq '.assets[] | "\(.name) \(.digest)"'
export const PROGRAMS = {
  gitleaks: {
    version: '8.30.1',
    sha256: '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb',
    url: (v) => `https://github.com/gitleaks/gitleaks/releases/download/v${v}/gitleaks_${v}_linux_x64.tar.gz`,
  },
  trivy: {
    version: '0.77.0',
    sha256: 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6',
    url: (v) => `https://github.com/aquasecurity/trivy/releases/download/v${v}/trivy_${v}_Linux-64bit.tar.gz`,
  },
};

export async function download(url, how) {
  const res = await ask(url, { seconds: 120, ...how });
  if (!res.ok) throw new Error(`the download answered ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

export async function installProgram(name, dir, opts) {
  const { version, sha256, url } = PROGRAMS[name];
  const file = await download(url(version), opts);
  if (createHash('sha256').update(file).digest('hex') !== sha256) {
    throw new Error(`the ${name} ${version} download is not the file that was pinned`);
  }
  mkdirSync(dir, { recursive: true });
  const archive = join(dir, `${name}.tar.gz`);
  writeFileSync(archive, file);
  const untar = await run('tar', ['-xzf', archive, '-C', dir, name], { cwd: dir });
  if (untar.code !== 0) throw new Error(untar.failed || lastLine(untar.stderr));
  return join(dir, name);
}

/**
 * Semgrep, Ruff and Lizard in an environment of their own, away from the repository's Python. Started
 * from a folder of ours: Python looks for its own parts in the current one first, and a repository can
 * hold a file called venv.py or logging.py.
 */
export async function installPython(source, dir, start = run) {
  const venv = join(dir, 'python');
  mkdirSync(dir, { recursive: true });
  const steps = [
    ['python3', ['-I', '-m', 'venv', venv]],
    // The file names every package, so pip only fetches them and works nothing out by itself.
    [join(venv, 'bin', 'pip'), ['install', '--quiet', '--disable-pip-version-check', '--only-binary', ':all:',
      '--no-deps', '--require-hashes', '-r', join(source, 'tools', 'requirements.txt')]],
  ];
  for (const [cmd, args] of steps) {
    const done = await start(cmd, args, { cwd: dir });
    if (done.code !== 0) throw new Error(done.failed || lastLine(done.stderr));
  }
  return join(venv, 'bin');
}

/** jscpd and the Anthropic SDK, exactly as locked in package-lock.json, without install scripts. */
export async function installNode(source) {
  const done = await run('npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', source], { cwd: source });
  if (done.code !== 0) throw new Error(done.failed || lastLine(done.stderr));
  return join(source, 'node_modules', '.bin');
}

/**
 * Starts every install at once. Each entry is a promise the check that needs it can wait for, so the
 * key scan does not wait for Semgrep to finish installing.
 */
export function installAll(source, dir) {
  const settle = (promise) => promise.then((path) => ({ path }), (err) => ({ error: err.message }));
  const python = settle(installPython(source, dir));
  const node = settle(installNode(source));
  const inside = (from, name) => from.then((r) => (r.error ? r : { path: join(r.path, name) }));
  return {
    gitleaks: settle(installProgram('gitleaks', dir)),
    trivy: settle(installProgram('trivy', dir)),
    semgrep: inside(python, 'semgrep'),
    ruff: inside(python, 'ruff'),
    lizard: inside(python, 'lizard'),
    jscpd: inside(node, 'jscpd'),
  };
}
