// A small client for the Scanify API (https://scanify.to/developers).
// Works without a key (limited per IP address); a key raises the limits.
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
export const VERSION = pkg.version;
export const DEFAULT_API = 'https://scanify.to/api/v1';

export class ScanifyError extends Error {
  constructor(message, { status = 0, code = 'error', retryAfter = null } = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

export function createClient({ baseUrl = DEFAULT_API, apiKey = '', fetchImpl = globalThis.fetch } = {}) {
  const base = (baseUrl || DEFAULT_API).replace(/\/+$/, '');
  const agent = `scanify-cli/${VERSION}`;
  const headers = {
    'User-Agent': agent,
    'X-Scanify-Client': agent,
    Accept: 'application/json',
    ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
  };

  async function request(method, path, { query, body, timeoutMs = 30000 } = {}) {
    const qs = query ? '?' + new URLSearchParams(Object.entries(query).filter(([, v]) => v != null && v !== '')) : '';
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(base + path + qs, {
        method,
        headers: body ? { ...headers, 'Content-Type': 'application/json' } : headers,
        body: body ? JSON.stringify(body) : undefined,
        signal: ctl.signal,
      });
    } catch (e) {
      throw new ScanifyError(e.name === 'AbortError'
        ? 'Scanify did not answer in time. Treat the link as unchecked.'
        : `Could not reach Scanify (${e.cause?.code || e.message}). Treat the link as unchecked.`, { code: 'unreachable' });
    } finally {
      clearTimeout(timer);
    }
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) {
      const err = data?.error || {};
      const retry = Number(res.headers?.get?.('retry-after') || err.retry_after || data?.retry_after) || null;
      throw new ScanifyError(err.message || `Scanify answered HTTP ${res.status}.`, { status: res.status, code: err.code || 'http_error', retryAfter: retry });
    }
    return data;
  }

  return {
    hasKey: !!apiKey,
    check: (url, { visit } = {}) => request('GET', '/check', { query: { url, visit } }),
    batch: (urls, { visit } = {}) => request('POST', '/check/batch', { body: { urls, visit }, timeoutMs: 120000 }),
    extract: text => request('POST', '/extract', { body: { text }, timeoutMs: 120000 }),
    expand: url => request('GET', '/expand', { query: { url } }),
    domain: name => request('GET', `/domain/${encodeURIComponent(name)}`),
    signin: (url, { brand, visit } = {}) => request('POST', '/check/login', { body: { url, brand, visit }, timeoutMs: 60000 }),
    pay: (url, { merchant, visit } = {}) => request('POST', '/check/payment', { body: { url, merchant, visit }, timeoutMs: 60000 }),
    usage: () => request('GET', '/usage'),
  };
}
