// What a lock file pins, and what the registries know about a version: when it came out, whether it
// runs a script when it is installed, whether its makers took it back, and whether somebody reported it
// as malicious.
import { compareVersions } from './versions.mjs';
import { ask } from './web.mjs';

const NPM = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json)$/;
const PNPM = /(^|\/)pnpm-lock\.yaml$/;
const CARGO = /(^|\/)Cargo\.lock$/;

export const isLock = (path) => NPM.test(path) || PNPM.test(path) || CARGO.test(path);

const CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index';
const npmAddress = (name, version) => `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`;

/**
 * Every version a lock file pins, or nothing at all when it is written in a form that is not known here.
 * The same name and version from another address or with another checksum is an entry of its own.
 *   outside        it is not the one the registry gives out under that name
 *   packedScript   it sits inside the download of another package and runs a script when it is installed.
 *                  The registry knows nothing of such a copy, only the lock file does
 */
export function readLock(path, text) {
  const pinned = new Map();
  const add = (kind, name, version, { outside, packedScript = false }, ...from) =>
    pinned.set([kind, `${name}@${version}`, packedScript, ...from].join(' '), { kind, name, version, outside, packedScript });
  const lines = text.replace(/\r\n/g, '\n');
  if (NPM.test(path)) {
    for (const [place, p] of Object.entries(JSON.parse(text).packages ?? {})) {
      if (!place.includes('node_modules/') || p.link) continue;
      const name = p.name || place.split('node_modules/').pop();
      // Without an address npm asks the registry for it, or it sits inside the download of another package.
      const outside = Boolean(p.resolved) && p.resolved !== npmAddress(name, p.version);
      add('npm', name, p.version, { outside, packedScript: Boolean(p.inBundle && p.hasInstallScript) }, p.resolved, p.integrity);
    }
  } else if (PNPM.test(path)) {
    // Since version 11 pnpm writes two documents into the file: the first is about pnpm itself. Before
    // version 9 it named packages from elsewhere in ways of their own, so such a file counts as unknown.
    const documents = lines.split(/^---$/m).filter((d) => d.trim());
    if (documents.some((d) => !/^lockfileVersion: '?9\./m.test(d))) return pinned;
    for (const document of documents) {
      const section = document.split(/^packages:$/m)[1]?.split(/^\S/m)[0] ?? '';
      for (const [, name, version, body] of section.matchAll(/^ {2}'?((?:@[^/\s]+\/)?[^@\s'/]+)@([^'\n]+?)'?:\n((?: {4}.*\n?)*)/gm)) {
        const source = /^ {4}resolution: (.*)$/m.exec(body)?.[1] ?? '';
        add('npm', name, version, { outside: !/^\d/.test(version) || !/^\{integrity: [^,]+\}$/.test(source) }, source);
      }
    }
  } else if (CARGO.test(path)) {
    for (const block of lines.split('[[package]]').slice(1)) {
      const field = (key) => new RegExp(`^${key} = "(.*)"$`, 'm').exec(block)?.[1];
      const source = field('source');
      // Without a source it is a crate of the project itself.
      if (source) add('crate', field('name'), field('version'), { outside: source !== CRATES_IO }, source, field('checksum'));
    }
  }
  return pinned;
}

/** What the new lock file pins that the old one did not, each with the entries the project `had` of it. */
export function added(before, after) {
  const had = Map.groupBy(before.values(), (p) => `${p.kind} ${p.name}`);
  return [...after].filter(([key]) => !before.has(key)).map(([, p]) => ({ ...p, had: had.get(`${p.kind} ${p.name}`) ?? [] }));
}

export function crateIndexUrl(name) {
  const n = name.toLowerCase();
  const folders = n.length < 3 ? [n.length] : n.length === 3 ? [3, n[0]] : [n.slice(0, 2), n.slice(2, 4)];
  return `https://index.crates.io/${[...folders, n].map((part) => encodeURIComponent(part)).join('/')}`;
}

const UNKNOWN = { published: null, withdrawn: '', deprecated: false, script: false };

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
  const npmUrl = (name) => `https://registry.npmjs.org/${encodeURIComponent(name)}`;
  // The document of a popular package is many megabytes, so only what is asked for is kept.
  const npm = (name) => once(`npm ${name}`, async () => {
    const { time = {}, versions = {} } = await (await get(npmUrl(name))).json();
    return new Map(Object.entries(versions).map(([v, { scripts = {}, deprecated }]) => [v, {
      ...UNKNOWN, published: time[v] ?? null, deprecated: Boolean(deprecated), script: Boolean(scripts.preinstall || scripts.install || scripts.postinstall),
    }]));
  });
  const crate = (name) => once(`crate ${name}`, async () => {
    const lines = (await (await get(crateIndexUrl(name))).text()).trim().split('\n').map((l) => JSON.parse(l));
    return new Map(lines.map((v) => [v.vers, { ...UNKNOWN, published: v.pubtime ?? null, withdrawn: v.yanked ? 'was withdrawn from crates.io' : '' }]));
  });

  return {
    /**
     * When a version came out (null when nobody says), whether it was withdrawn, whether its makers advise
     * against it, and whether it runs a script when it is installed. The last two are known for npm only:
     * crates.io does not say which crates run code while they are built.
     */
    async facts({ kind, name, version }) {
      const known = (await (kind === 'npm' ? npm(name) : crate(name))).get(version);
      return known ?? { ...UNKNOWN, withdrawn: `is not on ${kind === 'npm' ? 'npm' : 'crates.io'}` };
    },

    async latest({ kind, name }) {
      if (kind === 'npm') return (await (await get(`${npmUrl(name)}/latest`)).json()).version;
      const stable = [...(await crate(name))].filter(([v, m]) => !m.withdrawn && !v.split('+')[0].includes('-')).map(([v]) => v);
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
