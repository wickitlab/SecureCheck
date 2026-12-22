// Turns what each scanner wrote into one shape of finding. Pure functions, no files and no network,
// so every format can be tested against a small sample of the real thing.
//
// A finding: { check, severity, rule, text, file?, line?, ...extras the report uses }
// Severity:  critical | high | medium | low

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];

const TEST_PATH = /(^|\/)(tests?|__tests__|specs?|fixtures?|__fixtures__|mocks?|__mocks__|testdata|e2e)\/|[._-](test|tests|spec|smoke)\.[a-z]+$|(^|\/)test_[^/]*\.py$|_tests?\.(py|rs|go|dart)$|\.Tests\//i;
const TEST_CLASS = /Tests?\.cs$/; // not GetLatest.cs
const SAMPLE_PATH = /(^|\/)(examples?|samples?)\//i;

/**
 * Written by a tool or copied in from elsewhere: nobody here maintains these lines. Folders like bin,
 * build and target are not on the list: what a compiler puts there is not in git, so a file that is there
 * was written by hand ("src/bin/server.rs", "bin/cli.js").
 */
const GENERATED_PATH = /(^|\/)(node_modules|vendor|\.vendor|dist|coverage|\.next|\.turbo|generated|__generated__|src-tauri\/gen|wwwroot\/lib|third[_-]?party)\/|\.min\.(js|css|mjs)$|(^|[/._-])bundle\.(js|css|mjs)$|\.(g|designer|generated)\.[a-z]+$|\.lock$|(^|\/)(package-lock\.json|pnpm-lock\.yaml|packages\.lock\.json|npm-shrinkwrap\.json)$/i;

export const isTestPath = (path) => TEST_PATH.test(path) || TEST_CLASS.test(path);
/** Tests, and code that shows how something is used. A random string in there is nearly always made up. */
export const isSidePath = (path) => isTestPath(path) || SAMPLE_PATH.test(path);
export const isGeneratedPath = (path) => GENERATED_PATH.test(path);

/** How serious a scanner's own word for it is, in ours. */
export function severityOf(word) {
  switch (String(word ?? '').toLowerCase()) {
    case 'critical': return 'critical';
    case 'high': case 'error': return 'high';
    case 'medium': case 'moderate': case 'warning': return 'medium';
    default: return 'low';
  }
}

export function countBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

/**
 * Gitleaks JSON. One entry per rule and file, because one string that moved around in the history is
 * reported once per commit. Its catch-all rule goes by randomness alone, so in a test file it is
 * listed as low instead of raising the alarm. The rules for a known kind of key always count.
 */
export function parseGitleaks(report) {
  if (!Array.isArray(report)) throw new Error('the report is not a list');
  const places = new Map();
  for (const f of report) {
    const id = `${f.RuleID} ${f.File}`;
    const seen = places.get(id);
    if (seen) {
      seen.times++;
      continue;
    }
    const guess = f.RuleID === 'generic-api-key' && isSidePath(f.File);
    places.set(id, {
      check: 'keys',
      severity: guess ? 'low' : 'critical',
      rule: f.RuleID,
      text: guess ? 'Random-looking text in a test file' : firstSentence(f.Description) || 'Looks like a key',
      file: f.File,
      line: f.StartLine,
      commit: String(f.Commit ?? '').slice(0, 10),
      times: 1,
    });
  }
  return [...places.values()];
}

/** Actions whose tag is as trustworthy as the runner itself, or that belong to the same owner. */
function isOwnAction(line, owner) {
  const used = /uses:\s*['"]?([^@'"\s]+)@/.exec(line ?? '')?.[1];
  if (!used) return false;
  const [by] = used.toLowerCase().split('/');
  return by === 'actions' || by === 'github' || by === owner.toLowerCase() || used.toLowerCase().startsWith('wickitlab/securecheck');
}

/** Semgrep JSON, split into hints about the code and hints about how the repository is set up. */
export function parseSemgrep(report, { owner = '', lineOf = () => '' } = {}) {
  if (!Array.isArray(report?.results)) throw new Error('the report has no results');
  if (!report.paths?.scanned?.length) throw new Error('Semgrep read no files');
  const findings = [];
  for (const r of report.results) {
    const rule = String(r.check_id).split('.').pop();
    const file = r.path.replaceAll('\\', '/');
    const settings = /(^|\/)(\.github\/|action\.ya?ml$|Dockerfile|docker-compose|pnpm-workspace\.yaml$|\.npmrc$)/i.test(file);
    if (rule === 'github-actions-mutable-action-tag' && isOwnAction(lineOf(file, r.start.line), owner)) continue;
    findings.push({
      check: settings ? 'settings' : 'code',
      severity: severityOf(r.extra?.severity),
      rule,
      text: firstSentence(r.extra?.message),
      file,
      line: r.start.line,
      url: r.extra?.metadata?.source,
    });
  }
  // A rule that timed out or a file it could only partly read: worth a word, not an alarm.
  const partly = new Set((report.errors ?? []).map((e) => e.path).filter(Boolean));
  return { findings, scanned: report.paths.scanned.length, partly: partly.size };
}

// Licences that ask you to publish your own code when you ship it together with theirs. LGPL and MPL are
// not among them: they only ask something of whoever changes that package itself.
const COPYLEFT = /^(A?GPL|SSPL|OSL|EUPL|CPAL|RPL|CC-BY-(NC-)?SA)\b/i;

/** "MIT OR GPL-3.0" leaves you the choice, "MIT AND GPL-3.0" does not. What is in brackets is settled first. */
export function isCopyleft(licence) {
  const inner = /\(([^()]*)\)/;
  let open = licence;
  while (inner.test(open)) open = open.replace(inner, (_, part) => (isCopyleft(part) ? 'GPL' : 'other'));
  return open.split(/\s+OR\s+/i).every((choice) => choice.split(/\s+AND\s+/i).some((part) => COPYLEFT.test(part.trim()) && !/exception/i.test(part)));
}

export function parseTrivy(report) {
  if (!report || typeof report !== 'object' || !('SchemaVersion' in report)) throw new Error('not a Trivy report');
  const packages = [];
  const settings = [];
  const licences = new Map();
  const lists = [];
  for (const r of report.Results ?? []) {
    if (r.Class === 'lang-pkgs' || r.Class === 'os-pkgs') lists.push(r.Target);
    for (const v of r.Vulnerabilities ?? []) {
      packages.push({
        check: 'packages',
        severity: severityOf(v.Severity),
        rule: v.VulnerabilityID,
        text: firstSentence(v.Title) || v.VulnerabilityID,
        file: r.Target,
        name: v.PkgName,
        version: v.InstalledVersion,
        fix: v.FixedVersion || '',
        url: v.PrimaryURL,
      });
    }
    for (const m of r.Misconfigurations ?? []) {
      if (m.Status && m.Status !== 'FAIL') continue;
      settings.push({
        check: 'settings',
        severity: severityOf(m.Severity),
        rule: m.ID,
        text: m.Title,
        file: r.Target,
        line: m.CauseMetadata?.StartLine,
        url: m.PrimaryURL,
      });
    }
    // Once per package, however many lock files it is in.
    for (const l of (r.Licenses ?? []).filter((x) => isCopyleft(x.Name ?? ''))) {
      const text = `${l.PkgName || l.FilePath} is under ${l.Name}`;
      if (!licences.has(text)) licences.set(text, { check: 'licences', severity: 'low', rule: l.Name, text, file: r.Target });
    }
  }
  return { packages, settings, licences: [...licences.values()], lists };
}

/** GitHub's own list of open package alerts (REST, Dependabot alerts). */
export function parseAlerts(alerts) {
  if (!Array.isArray(alerts)) throw new Error('the alert list is not a list');
  return alerts.map((a) => ({
    check: 'packages',
    severity: severityOf(a.security_vulnerability?.severity ?? a.security_advisory?.severity),
    rule: a.security_advisory?.cve_id || a.security_advisory?.ghsa_id || `alert ${a.number}`,
    text: firstSentence(a.security_advisory?.summary),
    file: a.dependency?.manifest_path,
    name: a.dependency?.package?.name,
    fix: a.security_vulnerability?.first_patched_version?.identifier || '',
    devOnly: a.dependency?.scope === 'development',
    alert: a.number,
    url: a.html_url,
  }));
}

export function parseEslint(report) {
  if (!Array.isArray(report)) throw new Error('the report is not a list');
  return report.reduce((n, f) => n + f.messages.length, 0);
}

/** `ruff format --check` prints a summary line; 0 means all tidy, 1 means it would change files. */
export function parseRuffFormat({ code, stdout }) {
  if (code === 0) return 0;
  const said = /(\d+) files? would be reformatted/.exec(stdout);
  if (code === 1 && said) return Number(said[1]);
  throw new Error(`ruff format stopped with code ${code}`);
}

/** `cargo fmt --check` prints one "Diff in <file>:<line>:" per place. Counted per file. */
export function parseCargoFmt({ code, stdout, stderr }) {
  if (code === 0) return 0;
  const files = new Set([...stdout.matchAll(/^Diff in (.+?):?\d*:?$/gm)].map((m) => m[1]));
  if (files.size) return files.size;
  throw new Error(lastLine(stderr) || `cargo fmt stopped with code ${code}`);
}

/**
 * `cargo clippy --message-format json`. The library and its tests are built separately and report the
 * same line twice, so lints are counted once per place. A build that broke is not a zero: `broken`
 * then says on what. A lint the project itself turned into an error is still a lint.
 */
export function parseClippy({ code, stdout, stderr }) {
  const places = new Map();
  let broken = '';
  for (const line of stdout.split('\n')) {
    if (!line.startsWith('{')) continue;
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    if (entry.reason !== 'compiler-message') continue;
    const { level, message, code: rule, spans } = entry.message;
    const isLint = rule && !/^E\d+$/.test(rule.code);
    if (level === 'error' && !isLint && !/^aborting due to/.test(message)) broken ||= message;
    const at = spans?.find((s) => s.is_primary);
    if (isLint && at) places.set(`${rule.code} ${at.file_name}:${at.line_start}`, entry.message.rendered ?? message);
  }
  // A build script that fails (a missing system library, say) only shows up on stderr.
  if (!broken && code !== 0 && !places.size) broken = buildError(stderr) || `cargo stopped with code ${code}`;
  return { count: places.size, broken: broken.slice(0, 250), messages: [...places.values()] };
}

/** What cargo says went wrong, and what the build script itself said about it. */
function buildError(stderr) {
  const error = /^error(?:\[\w+\])?: (.+)$/m.exec(stderr)?.[1].replace(/ \(\/[^)]*\)/, '');
  if (!error) return lastLine(stderr);
  const own = /^ *--- stderr\n((?: +.*\n?)+)/m.exec(stderr)?.[1] ?? '';
  const why = own.split('\n').map((l) => l.trim()).filter((l) => l && !/^(note:|thread '|stack backtrace|warning:)/.test(l)).at(-1);
  return why ? `${error}: ${why}` : error;
}

/** `dotnet format whitespace --report`: one entry per file that would change. */
export function parseDotnetFormat(report) {
  if (!Array.isArray(report)) throw new Error('the report is not a list');
  return new Set(report.map((d) => d.FilePath)).size;
}

export function parseLizard(stdout) {
  return [...stdout.matchAll(/^(.+?):(\d+): warning: (.+?) has \d+ NLOC, (\d+) CCN/gm)]
    .map(([, file, line, name, ccn]) => ({ file: file.replace(/^\.\//, ''), line: Number(line), name, ccn: Number(ccn) }))
    .sort((a, b) => b.ccn - a.ccn);
}

export function parseJscpd(report) {
  const total = report?.statistics?.total;
  if (!total) throw new Error('the report has no totals');
  return { blocks: total.clones, lines: total.duplicatedLines };
}

/** Enough of a scanner's message to know what it is about. */
export function firstSentence(text) {
  const flat = String(text ?? '').replace(/\s+/g, ' ').trim();
  const end = flat.search(/[.!?](\s|$)/);
  const cut = end > 0 ? flat.slice(0, end) : flat;
  return cut.length > 200 ? `${cut.slice(0, 197)}...` : cut;
}

export function lastLine(text) {
  return String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean).pop()?.slice(0, 200) ?? '';
}
