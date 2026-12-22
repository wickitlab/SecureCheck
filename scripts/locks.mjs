// What a lock file pins, and what the registries know about a version: when it came out, whether it
// runs a script when it is installed, whether its makers took it back, whether somebody reported it as
// malicious, and its known holes.
import { compareVersions } from './versions.mjs';
import { ask, each } from './web.mjs';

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

const UNKNOWN = { published: null, withdrawn: '', takenBack: false, script: false };

/**
 * The npm releases their makers took back: they advise against them and still stand behind another one of
 * the same line, or only behind older ones. An old line, or a whole package, that nobody looks after any
 * more carries the same mark in the registry, but there is nothing wrong with the release itself.
 */
export function takenBack(versions) {
  const line = (v) => /^(?:0\.)?\d+/.exec(v)?.[0];
  // A trial version is easily forgotten when a line is given up, so it counts only where nothing else is.
  const all = Object.keys(versions);
  const full = all.filter((v) => !v.includes('-'));
  const good = (full.length ? full : all).filter((v) => !versions[v].deprecated);
  const lines = new Set(good.map(line));
  const newest = good.sort(compareVersions).at(-1);
  return new Set(all.filter((v) => versions[v].deprecated
    && (lines.has(line(v)) || (newest && compareVersions(v, newest) > 0))));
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
  const npmUrl = (name) => `https://registry.npmjs.org/${encodeURIComponent(name)}`;
  // The document of a popular package is many megabytes, so only what is asked for is kept.
  const npm = (name) => once(`npm ${name}`, async () => {
    const { time = {}, versions = {} } = await (await get(npmUrl(name))).json();
    const back = takenBack(versions);
    return new Map(Object.entries(versions).map(([v, { scripts = {} }]) => [v, {
      ...UNKNOWN, published: time[v] ?? null, takenBack: back.has(v), script: Boolean(scripts.preinstall || scripts.install || scripts.postinstall),
    }]));
  });
  const crate = (name) => once(`crate ${name}`, async () => {
    const lines = (await (await get(crateIndexUrl(name))).text()).trim().split('\n').map((l) => JSON.parse(l));
    return new Map(lines.map((v) => [v.vers, { ...UNKNOWN, published: v.pubtime ?? null, withdrawn: v.yanked ? 'was withdrawn from crates.io' : '' }]));
  });

  // The numbers of all reports in the open list at osv.dev, per version.
  const reports = async (packages) => {
    const key = (p) => `${p.kind} ${p.name}@${p.version}`;
    const open = [...new Map(packages.map((p) => [key(p), { version: p.version, package: { name: p.name, ecosystem: p.kind === 'npm' ? 'npm' : 'crates.io' } }]))];
    const ids = new Map(open.map(([k]) => [k, []]));
    while (open.length) {
      const part = open.splice(0, 500);
      const { results } = await (await get('https://api.osv.dev/v1/querybatch', { method: 'POST', body: JSON.stringify({ queries: part.map(([, query]) => query) }) })).json();
      part.forEach(([k, query], n) => {
        const { vulns = [], next_page_token: next } = results[n];
        ids.get(k).push(...vulns.map((v) => v.id));
        // A long or slow answer comes in parts, and the first one can be empty.
        if (next) open.push([k, { ...query, page_token: next }]);
      });
    }
    return (p) => ids.get(key(p));
  };
  const rating = (hole) => /^(low|moderate|medium|high|critical)$/i.exec(hole.database_specific?.severity)?.[0].toLowerCase();
  /** The first serious one of these holes. One that nobody rated counts as serious, to be careful. */
  const serious = async (ids) => {
    const holes = await each(ids, (id) => once(`hole ${id}`, async () => ({ ...(await (await get(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`)).json()), id })));
    const rated = holes.filter(rating).map((h) => h.id);
    const hole = holes.find((h) => (rating(h)
      ? ['high', 'critical'].includes(rating(h))
      // RustSec rates nothing. GitHub's copy of the same report does, and it is one of these as well.
      : !h.aliases?.some((id) => rated.includes(id)) && !h.affected?.some((a) => a.database_specific?.informational)));
    return hole && `${hole.id}, ${rating(hole) ?? 'not rated'}`;
  };

  return {
    /**
     * When a version came out (null when nobody says), whether it was withdrawn, whether its makers took it
     * back without removing it, and whether it runs a script when it is installed. The last two are known
     * for npm only: crates.io does not say which crates run code while they are built.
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

    /** The ones somebody reported as malicious. */
    async malicious(packages) {
      const ids = await reports(packages);
      return packages.filter((p) => ids(p).some((id) => id.startsWith('MAL-')));
    },

    /** The ones with a serious `hole` that is in none of the versions the project `had`. */
    async newHoles(packages) {
      // Not asked about: a copy from elsewhere, because its address can name a private repository, and an
      // entry without a version, because the answer would be every hole there ever was.
      const before = (p) => p.had.filter((old) => old.version && !old.outside);
      const ids = await reports(packages.flatMap((p) => [p, ...before(p)]));
      const looked = await each(packages, async (p) => {
        const known = before(p).flatMap((old) => ids(old));
        return { ...p, hole: await serious(ids(p).filter((id) => !known.includes(id))) };
      });
      return looked.filter((p) => p.hole);
    },
  };
}
