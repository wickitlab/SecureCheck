import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { alarmsOf, annotation, complete, fails, forSecurityTab, openly, sarifOf, summaryPage } from './report.mjs';
import { blind, counted, looked, skipped } from './scan.mjs';

const key = { check: 'keys', severity: 'critical', rule: 'stripe', text: 'Stripe key', file: 'src/a.js', line: 3, commit: 'abc123' };
const guess = { ...key, severity: 'low', file: 'test/a.js' };
const hole = (over) => ({ check: 'packages', severity: 'high', rule: 'CVE-1', text: 'Bad', file: 'package-lock.json', name: 'next', version: '14.0.0', fix: '14.2.1', url: 'https://x/1', ...over });
const hint = { check: 'code', severity: 'high', rule: 'sqli', text: 'Maybe', file: 'src/a.js', line: 9 };
const read = { check: 'ai', severity: 'high', rule: 'access', text: 'Anyone can delete', why: 'No owner check.', file: 'src/b.js', line: 7 };
const titles = (checks, full = false) => alarmsOf({ checks, full }).map((a) => a.title);

test('a quiet run: hints, counts and guesses do not need anybody', () => {
  assert.deepEqual(titles([looked('keys', [guess]), looked('code', [hint]), looked('settings', [hint]), counted('complexity', 90), blind('rust', 'no'), skipped('ai', 'no key')], true), []);
});

test('a key that looks real, and a security check that could not look, count on every run', () => {
  assert.deepEqual(titles([looked('keys', [key, guess]), blind('packages', 'down')]), ['Key in src/a.js:3', 'Packages: could not look']);
});

test('checks that went blind together are one thing to look at', () => {
  const checks = [blind('packages', 'other'), blind('code', 'semgrep: no rules'), blind('settings', 'semgrep: no rules', { count: 1, findings: [hint] })];
  assert.deepEqual(alarmsOf({ checks, full: false }).map((a) => [a.title, a.text]), [['Packages: could not look', 'other.'], ['Code and Settings: could not look', 'semgrep: no rules.']]);
});

test('what the AI review found before it stopped counts as well', () => {
  assert.deepEqual(titles([blind('ai', 'no credit', { count: 1, findings: [read] })]), ['AI review: could not look', 'Anyone can delete (high)']);
});

test('a hole in a package counts on the weekly run, when it is serious and has a fix', () => {
  const found = [hole(), hole({ severity: 'critical', fix: '14.10.0, 15.0.1', url: 'https://x/2' }), hole({ name: 'nofix', fix: '' }), hole({ name: 'small', severity: 'medium' })];
  assert.deepEqual(titles([looked('packages', found)]), []);
  const [alarm, ...rest] = alarmsOf({ checks: [looked('packages', found)], full: true });
  assert.equal(rest.length, 0);
  assert.equal(alarm.title, 'next 14.0.0 has 2 holes, the worst is critical');
  assert.equal(alarm.text, 'Fixed in 14.10.0.');
  assert.equal(alarm.url, 'https://x/2');
});

test('the fix to go to is the smallest step up from what is installed', () => {
  const fixed = (more) => alarmsOf({ checks: [looked('packages', [hole(more)])], full: true })[0].text;
  assert.equal(fixed({ version: '7.4.0', fix: '7.5.2, 6.3.1, 5.7.2' }), 'Fixed in 7.5.2.');
  assert.equal(fixed({ version: '6.2.0', fix: '7.5.2, 6.3.1, 5.7.2' }), 'Fixed in 6.3.1.');
  // GitHub's list does not say what is installed.
  assert.equal(fixed({ version: undefined, fix: '6.3.1' }), 'Fixed in 6.3.1.');
});

test('a finding of the AI review counts when it is serious', () => {
  assert.deepEqual(titles([looked('ai', [read, { ...read, severity: 'medium' }])]), ['Anyone can delete (high)']);
});

test('on a public page, holes and AI findings are a number', () => {
  const alarms = alarmsOf({ checks: [looked('keys', [key]), looked('packages', [hole()]), looked('ai', [read])], full: true });
  const shown = JSON.stringify(openly(alarms, { isPublic: true, repo: 'o/r' }));
  assert.ok(shown.includes('src/a.js') && shown.includes('1 package with a serious hole') && shown.includes('1 serious finding'));
  assert.ok(!/next|Anyone|owner check|src\/b\.js/.test(shown));
  // The details are where the holes came from: GitHub's list, or nowhere yet when that one is off.
  const place = (more) => openly(alarmsOf({ checks: [looked('packages', [hole(more)])], full: true }), { isPublic: true, repo: 'o/r' }).map((a) => [a.text, a.url])[0];
  assert.deepEqual(place({ alert: 7 }), ['Listed under Dependabot alerts.', 'https://github.com/o/r/security/dependabot']);
  assert.deepEqual(place(), ['Switch on Dependabot alerts to see which.', 'https://github.com/o/r/settings/security_analysis']);
  assert.deepEqual(openly(alarms, { isPublic: false }), alarms);
});

test('when the run goes red', () => {
  const quiet = [looked('code', [hint])];
  const red = (checks, failOn) => fails(checks, alarmsOf({ checks, full: true }), failOn);
  assert.equal(red(quiet, 'auto'), false);
  assert.equal(red(quiet, 'high'), true);
  assert.equal(red(quiet, 'critical'), false);
  assert.equal(red([looked('keys', [key])], 'auto'), true);
  assert.equal(red([looked('keys', [key])], 'none'), false);
  assert.equal(red([looked('keys', [guess])], 'low'), true);
  // A severity asks for a promise, and a scan that could not look can not give it.
  assert.equal(red([blind('code', 'down')], 'critical'), true);
  assert.equal(red([counted('complexity', 900)], 'low'), false);
});

test('a step that died is not taken for a clean one', () => {
  assert.deepEqual(titles(complete(null, { ai: false }).checks), ['The whole scan: could not look']);
  const results = { checks: [looked('code', []), looked('keys', [])] };
  assert.deepEqual(complete(results, { ai: true }).checks.map((c) => [c.id, c.state]), [['keys', 'clean'], ['code', 'clean'], ['ai', 'blind']]);
  assert.equal(complete(results, { ai: false }).checks.at(-1).state, 'skipped');
});

const results = (checks, more) => complete({ version: 2, sha: 'c0ffee', event: 'push', full: false, range: { label: 'this push' }, isPublic: false, checks, ...more }, { ai: false });

test('the page says what each check found, and text from a scanner can not become markup', () => {
  const nasty = { ...hint, isNew: true, text: '<img src=x> | [click](http://evil) `a`', file: 'src/a b.js' };
  const page = summaryPage({ results: results([looked('code', [hint, nasty]), blind('packages', 'x | y'), blind('settings', 'half', { count: 1, findings: [hint] }), counted('complexity', 7, { note: 'big ones' })]), alarms: [], failed: false, repo: 'o/r' });
  assert.match(page, /^## SecureCheck: nothing needs you/);
  assert.match(page, /\| Code \| 2 \(2 high\), 1 new \|/);
  assert.match(page, /\| Packages \| \*\*Could not look:\*\* x &#124; y \|/);
  assert.match(page, /\| Settings \| \*\*Could not look:\*\* half\. Found all the same: 1 \(1 high\) \|/);
  assert.match(page, /"New" means a line that changed in this push\./);
  assert.match(page, /\| Complex functions \| 7 \| big ones \|/);
  assert.ok(page.includes('(https://github.com/o/r/blob/c0ffee/src/a%20b.js#L9)'));
  assert.ok(!page.includes('<img') && !page.includes('[click]('));
  assert.ok(page.indexOf('high, new') < page.indexOf('| high |'), 'new ones come first');
});

test('a red run without a short list says why it is red', () => {
  const page = summaryPage({ results: results([looked('code', [hint])]), alarms: [], failed: true, repo: 'o/r' });
  assert.match(page, /because of the `fail-on` setting/);
});

test('a mark on the run page can not smuggle in a second command', () => {
  assert.equal(annotation({ title: 'a,b:c', text: 'one\n::error::two', file: 'x,y.js', line: 2 }, 'error'), '::error file=x%2Cy.js,line=2,title=a%2Cb%3Ac::one%0A::error::two');
});

test('findings for code scanning carry a place, a level and a score', () => {
  const run = sarifOf([read, hint, { check: 'keys', severity: 'low', rule: 'x' }]).runs[0];
  assert.deepEqual(run.results.map((r) => [r.ruleId, r.level]), [['ai/access', 'error'], ['code/sqli', 'error']]);
  assert.equal(run.results[0].message.text, 'Anyone can delete. No owner check.');
  assert.equal(run.results[0].locations[0].physicalLocation.region.startLine, 7);
  assert.deepEqual(run.tool.driver.rules.map((r) => r.properties['security-severity']), ['8.0', '8.0']);
});

test('code scanning repeats what it is told on the page of a pull request, so there the packages stay out', () => {
  const checks = [looked('keys', [key]), looked('packages', [hole()]), looked('code', [hint]), looked('ai', [read]), looked('licences', [hint])];
  const kinds = (event, isPublic) => forSecurityTab({ event, checks }, isPublic).map((f) => f.check);
  assert.deepEqual(kinds('pull_request', true), ['keys', 'code']);
  assert.deepEqual(kinds('schedule', true), ['keys', 'packages', 'code']);
  assert.deepEqual(kinds('pull_request', false), ['keys', 'packages', 'code']);
});

/** The script as the action runs it. */
function runReport(t, written, env = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'report-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const at = (name) => join(dir, name);
  mkdirSync(at('work'));
  mkdirSync(at('reports'));
  writeFileSync(at('reports/trivy.json'), '{"next":"14.0.0"}');
  if (written) writeFileSync(at('work/results.json'), JSON.stringify(written));
  const log = execFileSync(process.execPath, [fileURLToPath(new URL('./report.mjs', import.meta.url))], {
    encoding: 'utf8',
    env: { ...process.env, REPORTS: at('reports'), WORK: at('work'), GITHUB_REPOSITORY: 'o/r', GITHUB_SERVER_URL: 'https://github.com', GITHUB_RUN_ID: '77', GITHUB_RUN_ATTEMPT: '2', GITHUB_STEP_SUMMARY: at('page.md'), GITHUB_OUTPUT: at('out'), ...env },
  });
  const text = (name) => (existsSync(at(name)) ? readFileSync(at(name), 'utf8') : '');
  return { log, text, outputs: Object.fromEntries(text('out').trim().split('\n').map((l) => l.split('='))) };
}

const weekly = (isPublic) => ({ version: 2, sha: 'c0ffee', event: 'schedule', full: true, range: { label: 'the last 8 days' }, isPublic, checks: [looked('packages', [hole()]), looked('ai', [read])] });

test('a public repository: nothing private in the log, the page, the download or the marks', (t) => {
  for (const isPublic of [true, null]) {
    const { log, text, outputs } = runReport(t, weekly(isPublic));
    for (const [where, content] of Object.entries({ log, page: text('page.md'), download: text('reports/summary.json') + text('reports/trivy.json') })) {
      assert.ok(content !== '' , where);
      assert.ok(!/next|14\.2\.1|Anyone|owner check|src\/b\.js/.test(content), `${where}: ${content}`);
    }
    // Both places only the owner can see do get it.
    assert.ok(text('work/alarms.json').includes('next 14.0.0') && text('work/sarif-ai.sarif').includes('Anyone can delete'));
    assert.deepEqual([outputs.failed, outputs.alarms, outputs['sarif-ai'], outputs['ai-category']], ['true', '2', 'true', 'securecheck-ai/77-2']);
  }
});

test('a private repository gets the details on its own page', (t) => {
  const { text, outputs } = runReport(t, weekly(false), { FAIL_ON: 'none' });
  assert.match(text('page.md'), /next 14\.0\.0: Bad \(fixed in 14\.2\.1\)/);
  assert.match(text('page.md'), /Anyone can delete/);
  assert.deepEqual([outputs.failed, outputs['sarif-ai'], outputs['sarif-scanners']], ['false', 'false', 'false']);
});

test('a scan that never finished is red', (t) => {
  const { log, outputs } = runReport(t, null);
  assert.equal(outputs.failed, 'true');
  assert.match(log, /::error title=The whole scan%3A could not look::it stopped/);
});

test('a typo in fail-on is an error, not a scan that never fails', (t) => {
  assert.throws(() => runReport(t, weekly(false), { FAIL_ON: 'hihg' }), (err) => /fail-on is "hihg"/.test(err.stdout));
});
