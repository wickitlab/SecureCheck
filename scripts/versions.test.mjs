import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compareVersions, stepSize } from './versions.mjs';

test('versions are ordered by number, not by text', () => {
  const sorted = ['1.10.0', 'v1.2.0', '1.9.3', '2.0.0-rc.2', '2.0.0-rc.10', '2.0.0'];
  assert.deepEqual([...sorted].sort(compareVersions), ['v1.2.0', '1.9.3', '1.10.0', '2.0.0-rc.2', '2.0.0-rc.10', '2.0.0']);
  assert.equal(compareVersions('1.0', '1.0.0'), 0);
  assert.equal(compareVersions('1.0.0+build', '1.0.0'), 0);
});

test('below 1.0.0 the second number is the one that may break things', () => {
  const steps = { '1.2.3 1.2.4': 'patch', '1.2.3 1.3.0': 'minor', '1.2.3 2.0.0': 'major', '0.4.1 0.4.2': 'patch', '0.4.1 0.5.0': 'major', '0.0.3 0.0.4': 'major', '0.9.0 1.0.0': 'major', '6 7': 'major', '1.0.0 1.0.0': 'none', '1.0.0-rc.1 1.0.0': 'major' };
  for (const [pair, size] of Object.entries(steps)) assert.equal(stepSize(...pair.split(' ')), size, pair);
});
