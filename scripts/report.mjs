// Decides whether somebody has to look at this run, and writes it up: the summary page of the run,
// summary.json for other tools, findings for code scanning, and whether the run goes red.
//
// A public repository has public logs, summaries and downloads. There, holes in packages and findings
// of the AI review appear as a number only. The details go to the two places its owner alone can see:
// the Security tab and the Discord message.
import { appendFileSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { SEVERITIES, countBySeverity } from './parse.mjs';
import { CHECKS, blind, skipped } from './scan.mjs';
import { compareVersions } from './versions.mjs';

export const FAIL_ON = ['auto', 'none', 'low', 'medium', 'high', 'critical'];
const PRIVATE_CHECKS = ['packages', 'ai'];
const ROWS = 60;

const rank = (severity) => SEVERITIES.length - SEVERITIES.indexOf(severity);
const serious = (f) => rank(f.severity) >= rank('high');
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// ---- What needs a person ----------------------------------------------------------------------

/**
 * The short list. Everything else stays in the report, for whoever wants to read it.
 *   - a key that looks real
 *   - a security check that could not look
 *   - a serious hole in a package that has a fix, on the weekly run and not on every push
 *   - a serious finding of the AI review
 *   - an em dash in a new line, for those who asked for that check
 */
export function alarmsOf({ checks, full }) {
  const by = Object.fromEntries(checks.map((c) => [c.id, c]));
  const alarms = [];
  for (const f of by.keys?.findings.filter(serious) ?? []) {
    alarms.push({
      kind: 'key', file: f.file, line: f.line,
      title: `Key in ${f.file}:${f.line}`,
      text: `${f.text}. In the history since ${f.commit}. If it is real, revoke it first. If it is not, list it in .gitleaks.toml.`,
    });
  }
  // Checks that share a scanner go blind together. That is one thing to look at, not two.
  const blinded = checks.filter((c) => c.kind === 'security' && c.state === 'blind');
  for (const why of new Set(blinded.map((c) => c.why))) {
    alarms.push({ kind: 'blind', title: `${blinded.filter((c) => c.why === why).map((c) => c.name).join(' and ')}: could not look`, text: `${why}.` });
  }
  if (full) alarms.push(...packageAlarms(by.packages?.findings ?? []));
  for (const f of by.ai?.findings.filter(serious) ?? []) {
    alarms.push({ kind: 'ai', file: f.file, line: f.line, severity: f.severity, title: `${f.text} (${f.severity})`, text: `${f.file}:${f.line}. ${f.why}` });
  }
  if (by.style?.count) alarms.push({ kind: 'style', title: plural(by.style.count, 'new line has an em dash', 'new lines have an em dash'), text: by.style.note });
  return alarms;
}

/** One line per package, with the version that fixes all of its serious holes. */
function packageAlarms(findings) {
  const packages = new Map();
  for (const f of findings.filter((x) => serious(x) && x.fix)) {
    const seen = packages.get(f.name);
    // Trivy lists every branch that got a fix ("7.5.2, 6.3.1"). The one to go to is the smallest step up.
    const fixes = f.fix.split(',').map((v) => v.trim()).sort(compareVersions);
    const fix = fixes.find((v) => f.version && compareVersions(v, f.version) > 0) ?? fixes[0];
    if (!seen) packages.set(f.name, { ...f, fix, holes: 1 });
    else {
      seen.holes++;
      if (rank(f.severity) > rank(seen.severity)) Object.assign(seen, { severity: f.severity, url: f.url });
      if (compareVersions(fix, seen.fix) > 0) seen.fix = fix;
    }
  }
  return [...packages.values()]
    .sort((a, b) => rank(b.severity) - rank(a.severity))
    .map((p) => ({
      kind: 'package', severity: p.severity, url: p.url, listed: p.alert !== undefined,
      title: `${p.name} ${p.version ?? ''}`.trim() + ` has ${p.holes === 1 ? `a ${p.severity} hole` : `${p.holes} holes, the worst is ${p.severity}`}`,
      text: `Fixed in ${p.fix}.`,
    }));
}

/** What a public page may say about those. */
export function openly(alarms, { isPublic, repo, server = 'https://github.com' }) {
  if (!isPublic) return alarms;
  const count = (kind) => alarms.filter((a) => a.kind === kind).length;
  const hidden = [];
  if (count('package')) {
    const listed = alarms.every((a) => a.kind !== 'package' || a.listed);
    hidden.push({
      kind: 'package', title: `${plural(count('package'), 'package')} with a serious hole and a fix`,
      text: listed ? 'Listed under Dependabot alerts.' : 'Switch on Dependabot alerts to see which.',
      url: `${server}/${repo}/${listed ? 'security/dependabot' : 'settings/security_analysis'}`,
    });
  }
  if (count('ai')) {
    hidden.push({ kind: 'ai', title: `AI review: ${plural(count('ai'), 'serious finding')}`, text: 'The details are in the Security tab.', url: `${server}/${repo}/security/code-scanning` });
  }
  return [...alarms.filter((a) => a.kind !== 'package' && a.kind !== 'ai'), ...hidden];
}

/** Whether the run goes red. `auto` does for the short list, a severity for any finding that high. */
export function fails(checks, alarms, failOn) {
  if (failOn === 'none') return false;
  if (failOn === 'auto') return alarms.length > 0;
  if (alarms.some((a) => a.kind === 'blind' || a.kind === 'style')) return true;
  return checks.some((c) => c.kind === 'security' && c.findings.some((f) => rank(f.severity) >= rank(failOn)));
}

// ---- The summary page -------------------------------------------------------------------------

const cell = (text) => String(text ?? '').replace(/\s+/g, ' ').replace(/[\\|`*_[\]<>]/g, (c) => `&#${c.charCodeAt(0)};`);

function severities(findings) {
  const counts = countBySeverity(findings);
  return SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(', ');
}

function resultOf(c) {
  if (c.state === 'clean') return 'Nothing found';
  if (c.state === 'skipped') return `Skipped: ${cell(c.why)}`;
  if (c.state === 'blind') return `**Could not look:** ${cell(c.why)}${c.count ? `. Found all the same: ${c.count} (${c.severities})` : ''}`;
  if (c.kind === 'quality') return String(c.count);
  const fresh = c.findings.filter((f) => f.isNew).length;
  return `${c.count} (${c.severities})${fresh ? `, ${fresh} new` : ''}`;
}

export function summaryPage({ results, alarms, failed, repo, server = 'https://github.com' }) {
  const link = (f) => {
    const place = cell(f.line ? `${f.file}:${f.line}` : f.file);
    return f.file ? `[${place}](${server}/${repo}/blob/${results.sha}/${encodeURI(f.file)}${f.line ? `#L${f.line}` : ''})` : '';
  };
  const out = [`## SecureCheck: ${alarms.length ? `${plural(alarms.length, 'thing needs', 'things need')} you` : 'nothing needs you'}`, ''];
  for (const a of alarms) out.push(`- **${cell(a.title)}.** ${cell(a.text)}${a.url ? ` [More](${a.url})` : ''}`);
  if (alarms.length) out.push('');
  if (failed && !alarms.length) out.push('The run is red because of the `fail-on` setting: a finding below is that serious.', '');

  out.push('| Check | Result | Looked at | Time |', '| --- | --- | --- | --- |');
  for (const c of results.checks) out.push(`| ${c.name} | ${resultOf(c)} | ${cell(c.note)} | ${c.seconds ? `${c.seconds} s` : ''} |`);
  out.push('');

  const lists = { keys: 'Keys', packages: 'Packages', ai: 'AI review', code: 'Code hints, most are false alarms', settings: 'Settings hints', complexity: 'Most complex functions', licences: 'Copyleft licences' };
  for (const [id, title] of Object.entries(lists)) {
    const found = results.checks.find((c) => c.id === id)?.findings ?? [];
    if (!found.length) continue;
    const sorted = [...found].sort((a, b) => (b.isNew ? 1 : 0) - (a.isNew ? 1 : 0) || rank(b.severity) - rank(a.severity));
    out.push(`<details><summary>${title} (${found.length})</summary>`, '', '| Severity | Where | What |', '| --- | --- | --- |');
    for (const f of sorted.slice(0, ROWS)) {
      const what = f.name ? `${f.name} ${f.version ?? ''}: ${f.text}${f.fix ? ` (fixed in ${f.fix})` : ' (no fix yet)'}` : `${f.text} (${f.rule})`;
      out.push(`| ${f.severity}${f.isNew ? ', new' : ''} | ${link(f)} | ${cell(what)} |`);
    }
    if (found.length > ROWS) out.push(`| | | and ${found.length - ROWS} more, in the download below |`);
    out.push('', '</details>', '');
  }
  if (results.range?.label) out.push(`"New" means a line that changed in ${results.range.label}.`, '');
  return out.join('\n');
}

// ---- Code scanning ----------------------------------------------------------------------------

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
const SCORE = { critical: '9.5', high: '8.0', medium: '5.5', low: '2.0' };

export function sarifOf(findings) {
  const rules = new Map();
  const results = [];
  for (const f of findings.filter((x) => x.file)) {
    const id = `${f.check}/${f.rule}`;
    if (!rules.has(id)) {
      rules.set(id, { id, shortDescription: { text: f.check === 'ai' ? 'Found by the AI review' : f.text || f.rule }, properties: { 'security-severity': SCORE[f.severity], tags: ['security'] } });
    }
    results.push({
      ruleId: id,
      level: LEVEL[f.severity],
      message: { text: [f.text, f.why, f.fix && `Fixed in ${f.fix}.`].filter(Boolean).join('. ') || f.rule },
      locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: Math.max(1, f.line ?? 1) } } }],
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'SecureCheck', informationUri: 'https://github.com/wickitlab/SecureCheck', rules: [...rules.values()] } }, results }],
  };
}

// ---- Putting it together ----------------------------------------------------------------------

/** Adds what never got as far as reporting itself, so a step that died is not taken for a clean one. */
export function complete(results, { ai }) {
  const died = 'it stopped before it was done, see the log of this run';
  const whole = { version: 2, sha: '', event: '', full: false, checks: [{ ...blind('keys', died), name: 'The whole scan' }] };
  const checks = [...(results ?? whole).checks];
  if (!checks.some((c) => c.id === 'ai')) {
    checks.push(!results ? skipped('ai', 'the scan stopped before it') : ai ? blind('ai', died) : skipped('ai', 'no API key'));
  }
  const order = Object.keys(CHECKS);
  checks.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  for (const c of checks) c.severities = severities(c.findings);
  return { ...(results ?? whole), checks };
}

export function withoutDetails(results) {
  return { ...results, checks: results.checks.map((c) => (PRIVATE_CHECKS.includes(c.id) ? { ...c, findings: [] } : c)) };
}

/**
 * What the scanners found, for code scanning. What it is told about a pull request it repeats on the page
 * of that pull request, so in a public repository the packages stay out of it.
 */
export function forSecurityTab(results, isPublic) {
  const open = isPublic && results.event === 'pull_request';
  return results.checks.filter((c) => c.kind === 'security' && c.id !== 'ai' && !(open && PRIVATE_CHECKS.includes(c.id))).flatMap((c) => c.findings);
}

const command = (text) => String(text).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const property = (text) => command(text).replace(/:/g, '%3A').replace(/,/g, '%2C');

/** A red mark on the run page, and next to the line in a pull request. */
export function annotation(a, level) {
  const at = a.file ? `file=${property(a.file)},line=${a.line ?? 1},` : '';
  return `::${level} ${at}title=${property(a.title)}::${command(a.text)}`;
}

function main() {
  const env = process.env;
  const { REPORTS: reports, WORK: work } = env;
  const failOn = (env.FAIL_ON || 'auto').trim().toLowerCase();
  if (!FAIL_ON.includes(failOn)) {
    console.log(`::error::fail-on is "${command(failOn)}". Use one of: ${FAIL_ON.join(', ')}.`);
    process.exitCode = 1;
    return;
  }
  const path = join(work, 'results.json');
  const results = complete(existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null, { ai: env.AI === 'true' });
  // Unknown counts as public, so nothing is shown that should not be.
  const isPublic = results.isPublic !== false;
  const place = { isPublic, repo: env.GITHUB_REPOSITORY, server: env.GITHUB_SERVER_URL };

  const alarms = alarmsOf(results);
  const failed = fails(results.checks, alarms, failOn);
  writeFileSync(join(work, 'alarms.json'), JSON.stringify({ alarms, failed, failOn }));

  const shown = { results: isPublic ? withoutDetails(results) : results, alarms: openly(alarms, place) };
  if (isPublic) rmSync(join(reports, 'trivy.json'), { force: true });
  writeFileSync(join(reports, 'summary.json'), JSON.stringify({ ...shown.results, alarms: shown.alarms, failOn, failed }, null, 2));
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, summaryPage({ ...shown, failed, ...place }));
  for (const a of shown.alarms.slice(0, 10)) console.log(annotation(a, failed ? 'error' : 'warning'));

  // The two sets go up separately: what a scanner finds is found again on the next run, but the AI
  // review reads another week each time, and never says the same thing twice. So each run has a name of
  // its own for them, and closes nothing an earlier one reported.
  const ai = results.checks.find((c) => c.id === 'ai').findings;
  const uploads = {
    'sarif-ai': isPublic && ai.length ? ai : null,
    'sarif-scanners': env.UPLOAD_SARIF === 'true' ? forSecurityTab(results, isPublic) : null,
  };
  const outputs = [`failed=${failed}`, `alarms=${alarms.length}`, `ai-category=securecheck-ai/${env.GITHUB_RUN_ID}-${env.GITHUB_RUN_ATTEMPT}`];
  for (const [name, findings] of Object.entries(uploads)) {
    if (findings) writeFileSync(join(work, `${name}.sarif`), JSON.stringify(sarifOf(findings)));
    outputs.push(`${name}=${Boolean(findings)}`);
  }
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `${outputs.join('\n')}\n`);
  console.log(shown.alarms.length ? `${plural(alarms.length, 'thing needs', 'things need')} somebody to look.` : 'Nothing needs you.');
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) main();
