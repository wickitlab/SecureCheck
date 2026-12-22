// What a lock file pins, and what the registries know about a version: when it came out, whether it
// was withdrawn, and whether somebody reported it as malicious.
import { compareVersions } from './versions.mjs';
import { ask } from './web.mjs';

const NPM = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json)$/;
const PNPM = /(^|\/)pnpm-lock\.yaml$/;
const CARGO = /(^|\/)Cargo\.lock$/;

export const isLock = (path) => NPM.test(path) || PNPM.test(path) || CARGO.test(path);

/** Every pinned version, by "npm name@1.2.3". `outside` means it does not come from the registry. */
export function readLock(path, text) {
  const pinned = new Map();
  const add = (kind, name, version, more) => pinned.set(`${kind} ${name}@${version}`, { kind, name, version, outside: false, script: false, ...more });
  if (NPM.test(path)) {
    for (const [place, p] of Object.entries(JSON.parse(text).packages ?? {})) {
      if (!place.includes('node_modules/') || p.link) continue;
      const name = p.name || place.split('node_modules/').pop();
      const outside = Boolean(p.resolved) && !p.resolved.startsWith('https://registry.npmjs.org/');
      add('npm', name, p.version, { outside, script: Boolean(p.hasInstallScript) });
    }
  } else if (PNPM.test(path)) {
    const section = text.replace(/\r\n/g, '\n').split(/^packages:$/m)[1]?.split(/^\S/m)[0] ?? '';
    for (const [, name, version, body] of section.matchAll(/^ {2}'?((?:@[^/\s]+\/)?[^@\s']+)@([^'\n]+?)'?:\n((?: {4}.*\n?)*)/gm)) {
      const outside = !/^\d/.test(version) || /tarball:|type: git/.test(body);
      add('npm', name, version.split('(')[0], { outside });
    }
  } else if (CARGO.test(path)) {
    for (const block of text.replace(/\r\n/g, '\n').split('[[package]]').slice(1)) {
      const field = (key) => new RegExp(`^${key} = "(.*)"$`, 'm').exec(block)?.[1];
      const source = field('source');
      // Without a source it is a crate of the project itself.
      if (source) add('crate', field('name'), field('version'), { outside: !/^registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index$/.test(source) });
    }
  }
  return pinned;
}

/** What the new lock file pins that the old one did not. */
export function added(before, after) {
  const names = new Set([...before.values()].filter((p) => p.script).map((p) => p.name));
  return [...after].filter(([key]) => !before.has(key)).map(([, p]) => ({ ...p, newScript: p.script && !names.has(p.name) }));
}

export function crateIndexUrl(name) {
  const n = name.toLowerCase();
  const dir = n.length < 3 ? n.length : n.length === 3 ? `3/${n[0]}` : `${n.slice(0, 2)}/${n.slice(2, 4)}`;
  return `https://index.crates.io/${dir}/${n}`;
}

export function registry(how = {}) {
  const get = async (url, options) => {
    const res = await ask(url, { ...how, ...options });
    if (!res.ok) throw new Error(`${new URL(url).host} answered ${res.status} for ${decodeURIComponent(new URL(url).pathname.slice(1))}`);
    return res;
  };
  const cache = new Map();
  const once = (key, load) => {
    if (!cache.has(key)) cache.set(key, load());
    return cache.get(key);
  };
  const npmUrl = (name) => `https://registry.npmjs.org/${name.replace('/', '%2f')}`;
  // The document of a popular package is many megabytes, so only what is asked for is kept.
  const npm = (name) => once(`npm ${name}`, async () => {
    const { time = {}, versions = {} } = await (await get(npmUrl(name))).json();
    return new Map(Object.keys(versions).map((v) => [v, { published: time[v] ?? null, withdrawn: '' }]));
  });
  const crate = (name) => once(`crate ${name}`, async () => {
    const lines = (await (await get(crateIndexUrl(name))).text()).trim().split('\n').map((l) => JSON.parse(l));
    return new Map(lines.map((v) => [v.vers, { published: v.pubtime ?? null, withdrawn: v.yanked ? 'was withdrawn from crates.io' : '' }]));
  });

  return {
    /** When a version came out (null when nobody says), and whether its makers took it back. */
    async facts({ kind, name, version }) {
      const known = (await (kind === 'npm' ? npm(name) : crate(name))).get(version);
      return known ?? { published: null, withdrawn: `is not on ${kind === 'npm' ? 'npm' : 'crates.io'}` };
    },

    async latest({ kind, name }) {
      if (kind === 'npm') return (await (await get(`${npmUrl(name)}/latest`)).json()).version;
      const stable = [...(await crate(name))].filter(([v, m]) => !m.withdrawn && !v.includes('-')).map(([v]) => v);
      return stable.sort(compareVersions).at(-1);
    },

    /** The ones somebody reported as malicious, from the open list at osv.dev. */
    async malicious(packages) {
      const found = [];
      for (let i = 0; i < packages.length; i += 500) {
        const part = packages.slice(i, i + 500);
        const queries = part.map((p) => ({ version: p.version, package: { name: p.name, ecosystem: p.kind === 'npm' ? 'npm' : 'crates.io' } }));
        const { results } = await (await get('https://api.osv.dev/v1/querybatch', { method: 'POST', body: JSON.stringify({ queries }) })).json();
        part.forEach((p, n) => {
          if (results[n]?.vulns?.some((v) => v.id.startsWith('MAL-'))) found.push(p);
        });
      }
      return found;
    },
  };
}
