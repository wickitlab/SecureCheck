// One Discord message, and only when something needs a person. A quiet run stays quiet.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readEvent } from './changes.mjs';

const LINES = 8;

const escape = (text) => String(text).replace(/([\\*_~`|<>[\]])/g, '\\$1');
const cut = (text, max) => (text.length > max ? `${text.slice(0, max - 3)}...` : text);

/** Which run it was, in words. */
export function occasion(event, payload) {
  if (event === 'schedule') return 'Weekly scan';
  if (event === 'workflow_dispatch') return 'Scan started by hand';
  if (event === 'pull_request') return cut(`Pull request #${payload.pull_request?.number}: ${payload.pull_request?.title ?? ''}`, 200);
  return cut(`Push: ${String(payload.head_commit?.message ?? '').split('\n')[0]}`, 200);
}

export function messageOf({ alarms, failed, failOn, repo, event, payload, runUrl }) {
  if (!alarms.length && !failed) return null;
  const lines = alarms.slice(0, LINES).map((a) => cut(`**${escape(a.title)}**\n${escape(a.text)}${a.url ? ` [More](${a.url})` : ''}`, 420));
  if (alarms.length > LINES) lines.push(`And ${alarms.length - LINES} more, on the page of the run.`);
  if (!alarms.length) lines.push(`A finding is at or above the \`fail-on\` setting (${failOn}). See the page of the run.`);
  const needs = alarms.length === 1 ? 'one thing needs you' : `${alarms.length} things need you`;
  return {
    username: 'SecureCheck',
    // A file name or a finding must never be able to ping anybody.
    allowed_mentions: { parse: [] },
    embeds: [{
      title: cut(`${repo.split('/').pop()}: ${alarms.length ? needs : 'the scan is red'}`, 250),
      url: runUrl,
      color: 0xd64545,
      description: lines.join('\n\n'),
      footer: { text: occasion(event, payload) },
    }],
  };
}

export async function send(url, message, fetch = globalThis.fetch) {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(message), signal: AbortSignal.timeout(20_000) });
  // The address is a secret, so an error never repeats it.
  if (!res.ok) throw new Error(`Discord answered ${res.status}`);
}

async function main() {
  const env = process.env;
  const path = join(env.WORK, 'alarms.json');
  if (!existsSync(path)) throw new Error('there is nothing to send, the report step did not finish');
  const message = messageOf({
    ...JSON.parse(readFileSync(path, 'utf8')),
    repo: env.GITHUB_REPOSITORY,
    event: env.GITHUB_EVENT_NAME,
    payload: readEvent(),
    runUrl: `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`,
  });
  if (!message) return console.log('Nothing needs you, so no message.');
  await send(env.DISCORD_WEBHOOK_URL, message);
  console.log('Message sent.');
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  await main().catch((err) => {
    console.log(`::warning::The Discord message was not sent: ${err.message}`);
    process.exitCode = 1;
  });
}
