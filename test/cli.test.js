import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run, parseArgs } from '../src/cli.js';
import { findLinks } from '../src/links.js';
import { createClient, ScanifyError } from '../src/api.js';

const SAFE = { url: 'https://github.com/', final_url: 'https://github.com/', recommendation: 'allow', risk_score: 0, risk_level: 'safe', summary: 'No red flags found', signals: [], domain: { name: 'github.com' } };
const BAD = {
  url: 'http://paypa1-login.top/', final_url: 'http://paypa1-login.top/', recommendation: 'block', risk_score: 91, risk_level: 'critical',
  summary: 'Looks like a fake PayPal page', domain: { name: 'paypa1-login.top', age_days: 3 }, brand: { impersonates: 'paypal' },
  signals: [{ weight: 40, detail: 'Digits used to imitate "paypal"' }, { weight: 8, detail: '.top is often abused' }],
};
const MEH = { ...SAFE, url: 'https://new-shop.xyz/', recommendation: 'review', risk_score: 45, summary: 'New domain' };
// The API answers with the link normalised, as it does for real.
const norm = u => (/^https?:\/\//.test(u) ? u : `https://${u}/`);
const byUrl = u => (/paypa1/.test(u) ? BAD : /new-shop/.test(u) ? MEH : { ...SAFE, url: norm(u), final_url: norm(u) });

function harness({ client = {}, env = {}, stdinText } = {}) {
  const out = [], err = [], calls = [];
  const fake = {
    hasKey: false,
    check: async (url, o) => { calls.push(['check', url, o]); return byUrl(url); },
    ...client,
  };
  const io = { out: s => out.push(s), err: s => err.push(s), env: { SCANIFY_CONFIG_DIR: mkdtempSync(join(tmpdir(), 'scanify-')), ...env }, client: fake, color: false, sleep: async () => {}, stdinText };
  return { io, out, err, calls, text: () => out.join('\n'), fake };
}

test('a safe link exits 0 and says SAFE', async () => {
  const h = harness();
  assert.equal(await run(['github.com'], h.io), 0);
  assert.match(h.text(), /✓ SAFE {2}risk 0\/100 {2}https:\/\/github\.com/);
});

test('a malicious link exits 2 and shows why', async () => {
  const h = harness();
  assert.equal(await run(['http://paypa1-login.top/'], h.io), 2);
  assert.match(h.text(), /✗ MALICIOUS/);
  assert.match(h.text(), /Imitates: PayPal/);
  assert.match(h.text(), /registered 3 days ago/);
});

test('--fail-on decides the exit code', async () => {
  assert.equal(await run(['https://new-shop.xyz/'], harness().io), 0);
  assert.equal(await run(['https://new-shop.xyz/', '--fail-on', 'suspicious'], harness().io), 2);
  assert.equal(await run(['http://paypa1-login.top/', '--fail-on=never'], harness().io), 0);
  assert.equal(await run(['x.com', '--fail-on', 'sometimes'], harness().io), 1);
});

test('several links without a key are checked one by one, with a tally', async () => {
  const h = harness();
  assert.equal(await run(['github.com', 'http://paypa1-login.top/', 'https://new-shop.xyz/'], h.io), 2);
  assert.equal(h.calls.length, 3);
  assert.match(h.text(), /3 links checked: 1 malicious, 1 suspicious, 1 safe/);
});

test('several links with a key go in one batch request', async () => {
  let batched = null;
  const h = harness({ client: { hasKey: true, batch: async urls => { batched = urls; return { count: urls.length, results: urls.map(byUrl) }; } } });
  await run(['github.com', 'example.org'], h.io);
  assert.deepEqual(batched, ['github.com', 'example.org']);
  assert.equal(h.calls.length, 0);
});

test('waits out the per-minute limit, then carries on', async () => {
  let n = 0;
  const waits = [];
  const h = harness({
    client: { check: async url => { if (n++ === 0) throw new ScanifyError('Too many', { code: 'rate_limited', retryAfter: 12 }); return byUrl(url); } },
  });
  h.io.sleep = async ms => { waits.push(ms); };
  assert.equal(await run(['github.com'], h.io), 0);
  assert.deepEqual(waits, [12000]);
  assert.match(h.err.join('\n'), /Waiting 12s/);
});

test('the daily limit stops the run and points to a free key', async () => {
  const h = harness({ client: { check: async () => { throw new ScanifyError('Requests without a key are limited to 50 a day.', { code: 'daily_limit_reached' }); } } });
  assert.equal(await run(['github.com', 'example.org'], h.io), 1);
  assert.match(h.err.join('\n'), /50 a day/);
  assert.match(h.err.join('\n'), /free key/);
});

test('a link the API refuses is reported, the rest still run', async () => {
  const h = harness({ client: { check: async url => { if (url === 'bad') throw new ScanifyError('Not a valid URL.', { code: 'invalid_target' }); return byUrl(url); } } });
  assert.equal(await run(['check', 'bad', 'github.com'], h.io), 1);
  assert.match(h.text(), /NOT CHECKED {2}bad/);
  assert.match(h.text(), /1 safe, 1 not checked/);
});

test('--json prints the API answer untouched', async () => {
  const h = harness();
  await run(['http://paypa1-login.top/', '--json'], h.io);
  assert.deepEqual(JSON.parse(h.text()), BAD);
});

test('scan finds the links in piped text and skips email addresses', async () => {
  const h = harness({ stdinText: 'Your parcel is held: http://paypa1-login.top/ Reply to help@courier.com or see github.com. Logs in app.log' });
  assert.equal(await run(['scan'], h.io), 2);
  assert.deepEqual(h.calls.map(c => c[1]), ['http://paypa1-login.top/', 'github.com']);
  assert.match(h.text(), /2 links found/);
});

test('scan uses /extract when a key is set', async () => {
  let sent = null;
  const h = harness({
    stdinText: 'see github.com',
    client: { hasKey: true, extract: async t => { sent = t; return { count: 1, results: [SAFE], truncated: false }; } },
  });
  assert.equal(await run(['scan', '-'], h.io), 0);
  assert.equal(sent, 'see github.com');
});

test('scan reads several files and --json always gives a list', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'scanify-docs-'));
  const a = join(dir, 'a.md'), b = join(dir, 'b.md');
  writeFileSync(a, 'see github.com');
  writeFileSync(b, 'and https://new-shop.xyz/');
  const h = harness();
  assert.equal(await run(['scan', a, b, '--json'], h.io), 0);
  const j = JSON.parse(h.text());
  assert.equal(j.count, 2);
  assert.deepEqual(h.calls.map(c => c[1]), ['github.com', 'https://new-shop.xyz/']);
});

test('signin exits 2 when the page is not safe to use', async () => {
  const page = { recommendation: 'block', advice: 'Do not sign in.', safe_to_enter: false, brand: { expected: 'PayPal', verified: false, official_domains: ['paypal.com'] } };
  let args = null;
  const h = harness({ client: { signin: async (u, o) => { args = [u, o]; return page; } } });
  assert.equal(await run(['signin', 'http://paypa1-login.top/', '--brand', 'PayPal'], h.io), 2);
  assert.deepEqual(args, ['http://paypa1-login.top/', { brand: 'PayPal', visit: undefined }]);
  assert.match(h.text(), /NOT on its domains \(paypal\.com\)/);
  assert.match(h.text(), /Don't sign in here/);
});

test('key saves and removes the key file', async () => {
  const h = harness();
  assert.equal(await run(['key', 'sfy_test'], h.io), 0);
  const file = join(h.io.env.SCANIFY_CONFIG_DIR, 'config.json');
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).apiKey, 'sfy_test');
  assert.equal(await run(['key', '--remove'], h.io), 0);
  assert.equal(existsSync(file), false);
});

test('--no-visit asks the API not to open the link', async () => {
  const h = harness();
  await run(['github.com', '--no-visit'], h.io);
  assert.equal(h.calls[0][2].visit, 'never');
});

test('unknown commands fail with a hint', async () => {
  const h = harness();
  assert.equal(await run(['frobnicate'], h.io), 1);
  assert.match(h.err.join('\n'), /scanify --help/);
});

test('parseArgs handles values, = and short flags', () => {
  const a = parseArgs(['x.com', '--fail-on', 'suspicious', '--brand=PayPal', '-q', '--no-visit', '-k', 'sfy_1']);
  assert.deepEqual(a._, ['x.com']);
  assert.deepEqual(a.flags, { 'fail-on': 'suspicious', brand: 'PayPal', quiet: true, visit: false, key: 'sfy_1' });
});

test('findLinks keeps links and bare domains, drops emails and file names', () => {
  const t = 'Go to https://a.example/x?y=1). Or b.example.org, mail me@c.example. Edit index.js and README.md. https://a.example/x?y=1';
  assert.deepEqual(findLinks(t), ['https://a.example/x?y=1', 'b.example.org']);
});

test('the client sends the key and turns API errors into ScanifyError', async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push([url, init.headers.Authorization]);
    return { ok: false, status: 429, headers: { get: () => '30' }, json: async () => ({ error: { code: 'rate_limited', message: 'Too many requests.' } }) };
  };
  const c = createClient({ baseUrl: 'https://api.test/v1/', apiKey: 'sfy_x', fetchImpl });
  await assert.rejects(c.check('github.com'), e => e.code === 'rate_limited' && e.retryAfter === 30 && e.status === 429);
  assert.equal(seen[0][0], 'https://api.test/v1/check?url=github.com');
  assert.equal(seen[0][1], 'Bearer sfy_x');
});
