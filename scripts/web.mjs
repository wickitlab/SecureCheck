// One way to ask a server something: with a time limit, and with another try when the server or the
// network stumbles, so a hiccup somewhere else does not end up as an alarm.
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function ask(url, { fetch = globalThis.fetch, tries = 3, wait = 2000, seconds = 30, ...options } = {}) {
  for (let i = 1; ; i++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(seconds * 1000), ...options });
      if (i === tries || (res.status < 500 && res.status !== 429)) return res;
    } catch (err) {
      if (i === tries) throw new Error(`${new URL(url).host} could not be reached (${err.cause?.code ?? err.message})`);
    }
    await pause(wait * i);
  }
}

/** GitHub's API. An answer that is not a yes becomes an error that carries the status. */
export function github({ token, api = 'https://api.github.com', ...how }) {
  async function send(url, { method = 'GET', body, accept = 'application/vnd.github+json' } = {}) {
    const res = await ask(url, {
      ...how,
      // An answer can get lost on the way back. Asking again is fine, doing something twice is not.
      ...(method !== 'GET' && { tries: 1 }),
      method,
      headers: { authorization: `Bearer ${token}`, accept, 'x-github-api-version': '2022-11-28' },
      ...(body && { body: JSON.stringify(body) }),
    });
    if (res.ok) return res;
    const { message = '' } = await res.json().catch(() => ({}));
    throw Object.assign(new Error(`GitHub answered ${res.status} ${message}`.trim()), { status: res.status });
  }
  return {
    get: async (path) => (await send(api + path)).json(),
    file: async (path) => (await send(api + path, { accept: 'application/vnd.github.raw+json' })).text(),
    put: async (path, body) => (await send(api + path, { method: 'PUT', body })).json(),
    delete: async (path) => void (await send(api + path, { method: 'DELETE' })),
    /** Every page of a list. */
    async all(path) {
      const items = [];
      for (let url = api + path; url; ) {
        const res = await send(url);
        items.push(...(await res.json()));
        url = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get('link') ?? '')?.[1];
      }
      return items;
    },
  };
}

/** Does something for each item, a few at a time, and keeps the order. */
export async function each(items, work, atOnce = 8) {
  const done = [];
  let next = 0;
  const lane = async () => {
    while (next < items.length) {
      const i = next++;
      done[i] = await work(items[i]);
    }
  };
  await Promise.all(Array.from({ length: atOnce }, lane));
  return done;
}
