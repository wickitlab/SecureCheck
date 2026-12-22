// Comparing version numbers, for npm, crates.io and most other package managers.

const parse = (version) => {
  const [core, ...pre] = String(version).trim().replace(/^[v=\s]+/, '').split('+')[0].split('-');
  return { core: core.split('.').map((n) => Number.parseInt(n, 10) || 0), pre: pre.join('-') };
};

/** Negative when a is older than b, positive when it is newer. A pre-release is older than its release. */
export function compareVersions(a, b) {
  const [x, y] = [parse(a), parse(b)];
  for (let i = 0; i < Math.max(x.core.length, y.core.length); i++) {
    const diff = (x.core[i] ?? 0) - (y.core[i] ?? 0);
    if (diff) return diff;
  }
  if (x.pre === y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  return x.pre.localeCompare(y.pre, 'en', { numeric: true });
}

/**
 * How big a step from one version to the next is: 'patch', 'minor' or 'major'. Below 1.0.0 every part
 * counts one place higher, because that is how those projects use them: 0.4 to 0.5 may break things.
 */
export function stepSize(from, to) {
  const [x, y] = [parse(from).core, parse(to).core];
  const first = [0, 1, 2].findIndex((i) => (x[i] ?? 0) !== (y[i] ?? 0));
  if (first === -1) return parse(from).pre === parse(to).pre ? 'none' : 'major';
  const leading = [0, 1, 2].findIndex((i) => (x[i] ?? 0) !== 0);
  return first <= leading || leading === -1 ? 'major' : ['major', 'minor', 'patch'][first];
}
