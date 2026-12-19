// The scanify command. run() takes its input and output as arguments, so the
// tests can drive it without a terminal or the network.
import { readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { createClient, ScanifyError, VERSION, DEFAULT_API } from './api.js';
import { findLinks } from './links.js';
import * as fmt from './format.js';

const RANK = { allow: 0, review: 1, block: 2 };
const FAIL_ON = { malicious: 2, block: 2, suspicious: 1, review: 1, never: 99 };
const KEYLESS_TEXT_MAX = 10; // links checked one by one without a key
const VALUE_FLAGS = new Set(['key', 'api', 'fail-on', 'brand', 'merchant', 'max']);
const SHORT = { k: 'key', h: 'help', v: 'version', j: 'json', q: 'quiet' };

export const HELP = `scanify ${VERSION}: check a link before you click it

Usage
  scanify <link> [<link> ...]       check one or more links
  scanify expand <link>             see where a short link goes, hop by hop
  scanify domain <name>             domain age, registrar, certificate, look-alikes
  scanify signin <url> [--brand B]  check a page before you type a password
  scanify pay <url> [--merchant M]  check a page before you pay
  scanify scan [file ...]           check every link in files, an email or stdin
  scanify usage                     your plan and limits
  scanify key <your-key>            save an API key (scanify key --remove to delete it)

Options
  --json                 print the API's answer as JSON
  --quiet, -q            one line per link
  --fail-on <level>      exit 2 when a link is malicious (default), suspicious, or never
  --no-visit             check the domain only, without opening the link
  --key <key>            use this API key (or set SCANIFY_API_KEY)
  --help, --version

Exit codes: 0 nothing flagged, 2 a link reached --fail-on, 1 an error.
No key needed: 5 checks a minute and 50 a day. Files up to 2 GB and IP
addresses: https://scanify.to (170+ antivirus engines).`;

export function parseArgs(argv) {
  const out = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { out._.push(...argv.slice(i + 1)); break; }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      let name = eq === -1 ? a.slice(2) : a.slice(2, eq);
      let value = eq === -1 ? undefined : a.slice(eq + 1);
      if (name.startsWith('no-') && value === undefined) { out.flags[name.slice(3)] = false; continue; }
      if (VALUE_FLAGS.has(name) && value === undefined) value = argv[++i];
      out.flags[name] = value === undefined ? true : value;
    } else if (/^-[a-z]$/i.test(a)) {
      const name = SHORT[a[1]] || a[1];
      out.flags[name] = VALUE_FLAGS.has(name) ? argv[++i] : true;
    } else {
      out._.push(a);
    }
  }
  return out;
}

export function configPath(env) {
  return join(env.SCANIFY_CONFIG_DIR || join(homedir(), '.scanify'), 'config.json');
}
function readKey(env) {
  try { return JSON.parse(readFileSync(configPath(env), 'utf8')).apiKey || ''; } catch { return ''; }
}

function worst(results) {
  return results.reduce((m, r) => (r.error ? m : Math.max(m, RANK[r.recommendation] ?? 1)), -1);
}

export async function run(argv, io = {}) {
  const env = io.env || process.env;
  const out = io.out || (s => process.stdout.write(s + '\n'));
  const err = io.err || (s => process.stderr.write(s + '\n'));
  const sleep = io.sleep || (ms => new Promise(r => setTimeout(r, ms)));
  const args = parseArgs(argv);
  const f = args.flags;
  const p = fmt.painter(f.color !== false && !f.json && !env.NO_COLOR && (io.color ?? process.stdout.isTTY));

  if (f.version) { out(VERSION); return 0; }
  if (f.help || (!args._.length && !io.stdinText)) { out(HELP); return 0; }

  const failOn = FAIL_ON[String(f['fail-on'] || 'malicious').toLowerCase()];
  if (failOn === undefined) { err(`--fail-on takes malicious, suspicious or never, not "${f['fail-on']}".`); return 1; }
  const apiKey = String(f.key || env.SCANIFY_API_KEY || readKey(env) || '');
  const client = io.client || createClient({ baseUrl: f.api || env.SCANIFY_API_URL || DEFAULT_API, apiKey, fetchImpl: io.fetch });
  const visit = f.visit === false ? 'never' : undefined;
  const print = (obj, text) => out(f.json ? JSON.stringify(obj, null, 2) : text);

  // Checks links one at a time, waiting out the per-minute limit when there
  // is no key, so a short list still finishes.
  async function checkEach(urls) {
    const results = [];
    for (const url of urls) {
      for (let attempt = 0; ; attempt++) {
        try { results.push(await client.check(url, { visit })); break; } catch (e) {
          if (e.code === 'rate_limited' && attempt < 3) {
            const wait = Math.min(65, e.retryAfter || 15);
            if (!f.json) err(p.dim(`Waiting ${wait}s: without a key Scanify allows 5 checks a minute.`));
            await sleep(wait * 1000);
            continue;
          }
          if (['daily_limit_reached', 'unreachable', 'invalid_api_key', 'key_paused', 'account_paused'].includes(e.code)) throw e;
          results.push({ url, error: { code: e.code, message: e.message } });
          break;
        }
      }
    }
    return results;
  }

  function report(results, { header, list = false } = {}) {
    if (f.json) out(JSON.stringify(results.length === 1 && !list ? results[0] : { count: results.length, results }, null, 2));
    else {
      if (header) out(header);
      out(results.map(r => fmt.link(r, p, { verbose: !f.quiet })).join(f.quiet ? '\n' : '\n\n'));
      if (results.length > 1) out(`\n${fmt.tally(results, p)}`);
    }
    if (worst(results) >= failOn) return 2;
    return results.some(r => r.error) ? 1 : 0;
  }

  const [cmd, ...rest] = args._;
  try {
    switch (cmd) {
      case 'key': {
        const file = configPath(env);
        if (f.remove) { rmSync(file, { force: true }); out('Removed the saved key.'); return 0; }
        if (!rest[0]) { err('Usage: scanify key <your-key>. Get a free key at https://scanify.to/app#/developers'); return 1; }
        mkdirSync(dirname(file), { recursive: true });
        writeFileSync(file, JSON.stringify({ apiKey: rest[0] }, null, 2), { mode: 0o600 });
        out(`Saved to ${file}`);
        return 0;
      }
      case 'usage': {
        const r = await client.usage();
        print(r, fmt.usage(r, p));
        return 0;
      }
      case 'expand': {
        if (!rest[0]) { err('Usage: scanify expand <link>'); return 1; }
        const r = await client.expand(rest[0]);
        print(r, fmt.expand(r, p));
        return 0;
      }
      case 'domain': {
        if (!rest[0]) { err('Usage: scanify domain <name>'); return 1; }
        const r = await client.domain(rest[0].replace(/^https?:\/\//i, '').split('/')[0]);
        print(r, fmt.domain(r, p));
        return (RANK[r.recommendation] ?? 1) >= failOn ? 2 : 0;
      }
      case 'signin':
      case 'pay': {
        if (!rest[0]) { err(`Usage: scanify ${cmd} <url> ${cmd === 'pay' ? '[--merchant Name]' : '[--brand Name]'}`); return 1; }
        const r = cmd === 'pay'
          ? await client.pay(rest[0], { merchant: f.merchant || f.brand, visit })
          : await client.signin(rest[0], { brand: f.brand, visit });
        print(r, fmt.page(r, p, cmd));
        return r.safe_to_enter === false && (RANK[r.recommendation] ?? 2) >= Math.min(failOn, 2) ? 2 : 0;
      }
      case 'scan': {
        const files = rest.filter(x => x !== '-');
        const src = files.length === 1 ? files[0] : files.length ? `${files.length} files` : null;
        const text = files.length ? files.map(x => readFileSync(x, 'utf8')).join('\n') : io.stdinText ?? await readStdin();
        if (client.hasKey) {
          const r = await client.extract(text);
          if (!r.count) { print(r, 'No links found.'); return 0; }
          const code = report(r.results, { list: true, header: `${plural(r.count, 'link')} found${src ? ` in ${src}` : ''}.\n` });
          if (r.truncated && !f.json) err(p.dim('Only the first links were checked.'));
          return code;
        }
        const max = Math.min(Number(f.max) || KEYLESS_TEXT_MAX, KEYLESS_TEXT_MAX);
        const all = findLinks(text);
        if (!all.length) { print({ count: 0, results: [] }, 'No links found.'); return 0; }
        const urls = all.slice(0, max);
        const results = await checkEach(urls);
        const code = report(results, { list: true, header: `${plural(all.length, 'link')} found${src ? ` in ${src}` : ''}.\n` });
        if (all.length > urls.length && !f.json) {
          err(p.dim(`Checked the first ${urls.length}. A free key checks up to 25 at once: https://scanify.to/app#/developers`));
        }
        return code;
      }
      case 'file':
      case 'ip': {
        const page = cmd === 'file' ? 'https://scanify.to/file-scanner' : 'https://scanify.to/ip-checker';
        out(cmd === 'file'
          ? `File scans run on the website: drop the file at ${page}\nAny type, up to 2 GB, checked with 170+ antivirus engines.`
          : `IP lookups run on the website: ${page}\nFor a domain name, use "scanify domain <name>".`);
        return 0;
      }
      case 'check':
        return await checkLinks(rest);
      default:
        if (/^(https?:\/\/|[^\s/]+\.[a-z]{2,})/i.test(cmd || '')) return await checkLinks(args._);
        err(`Unknown command "${cmd}". Run "scanify --help".`);
        return 1;
    }
  } catch (e) {
    if (f.json) out(JSON.stringify({ error: { code: e.code || 'error', message: e.message } }, null, 2));
    else err(`${p.red('Error:')} ${e.message}`);
    if (e.code === 'daily_limit_reached' && !client.hasKey) err('A free key gives you more: https://scanify.to/app#/developers');
    return 1;
  }

  async function checkLinks(urls) {
    if (!urls.length) { err('Usage: scanify <link> [<link> ...]'); return 1; }
    if (urls.length > 1 && client.hasKey) {
      const r = await client.batch(urls, { visit });
      return report(r.results);
    }
    return report(await checkEach(urls));
  }
}

function plural(n, word) { return `${n} ${word}${n === 1 ? '' : 's'}`; }

async function readStdin() {
  if (process.stdin.isTTY) throw new ScanifyError('Give a file, or pipe text in: cat email.txt | scanify scan', { code: 'missing_input' });
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}
