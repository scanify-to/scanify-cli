// Turns API answers into short, plain terminal output. The first line of each
// result is the verdict, so it is the one thing a reader cannot miss.

export function painter(enabled) {
  const c = code => s => (enabled ? `\x1b[${code}m${s}\x1b[0m` : String(s));
  return { bold: c(1), dim: c(2), red: c(31), green: c(32), yellow: c(33), cyan: c(36), grey: c(90) };
}

const LABEL = { allow: 'SAFE', review: 'SUSPICIOUS', block: 'MALICIOUS' };
const MARK = { allow: '✓', review: '!', block: '✗' };

function verdict(rec, p) {
  const tone = { allow: p.green, review: p.yellow, block: p.red }[rec] || p.yellow;
  return tone(p.bold(`${MARK[rec] || '!'} ${LABEL[rec] || 'SUSPICIOUS'}`));
}

function topSignals(signals, n = 4) {
  return (signals || []).slice().sort((a, b) => (b.weight || 0) - (a.weight || 0)).slice(0, n);
}

const plural = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`;

// Brand keys come back in lower case ("paypal"); show them as names.
const BRAND_CASE = { paypal: 'PayPal', linkedin: 'LinkedIn', whatsapp: 'WhatsApp', youtube: 'YouTube', github: 'GitHub', dhl: 'DHL', usps: 'USPS', ups: 'UPS', hsbc: 'HSBC' };
const brandName = b => BRAND_CASE[String(b).toLowerCase()] || String(b).replace(/\b[a-z]/g, ch => ch.toUpperCase());

function domainBits(d, tls) {
  if (!d) return null;
  const bits = [d.name || d.domain];
  if (d.age_days != null) bits.push(`registered ${plural(d.age_days, 'day')} ago`);
  if (d.registrar) bits.push(`via ${d.registrar}`);
  if (tls) bits.push(tls.valid && tls.matches_host ? 'certificate valid' : 'certificate problem');
  if (d.resolves === false) bits.push('does not resolve');
  return bits.filter(Boolean).join(', ');
}

function sightings(s) {
  if (!s || s.new_to_scanify) return null;
  const first = String(s.first_seen || '').slice(0, 10);
  return `Checked ${plural(s.checks, 'time')} by ${plural(s.callers, 'person')} since ${first}${s.flagged_checks ? `, flagged ${plural(s.flagged_checks, 'time')}` : ''}.`;
}

// One link from /check, /check/batch or /extract.
export function link(r, p, { verbose = true } = {}) {
  if (r.error) return `${p.grey('? NOT CHECKED')}  ${r.url || r.input || ''}\n  ${r.error.message || r.error.code}`;
  const head = `${verdict(r.recommendation, p)}  ${p.dim(`risk ${r.risk_score ?? '?'}/100`)}  ${r.url}`;
  if (!verbose) return head;
  const lines = [head, `  ${r.summary}`];
  if (r.final_url && r.final_url !== r.url) {
    lines.push(`  Goes to: ${r.final_url}${r.redirects?.count ? ` (after ${plural(r.redirects.count, 'redirect')})` : ''}`);
  }
  const d = domainBits(r.domain, r.tls);
  if (d) lines.push(`  Domain: ${d}`);
  if (r.brand?.impersonates) lines.push(`  Imitates: ${brandName(r.brand.impersonates)}`);
  const sig = topSignals(r.signals);
  if (sig.length) lines.push('  Why:', ...sig.map(s => `    - ${s.detail}`));
  if (r.one_time_link && !r.visited) lines.push(`  Not opened: ${r.one_time_reason || 'it looks like a one-time link'}, so it still works for you.`);
  if (r.basis === 'well_known_domain') lines.push(p.dim('  Well-known site, answered from Scanify\'s list.'));
  const s = sightings(r.sightings);
  if (s) lines.push(p.dim(`  ${s}`));
  return lines.join('\n');
}

export function tally(results, p) {
  const n = { allow: 0, review: 0, block: 0, error: 0 };
  for (const r of results) n[r.error ? 'error' : r.recommendation in n ? r.recommendation : 'review']++;
  const parts = [];
  if (n.block) parts.push(p.red(`${n.block} malicious`));
  if (n.review) parts.push(p.yellow(`${n.review} suspicious`));
  parts.push(p.green(`${n.allow} safe`));
  if (n.error) parts.push(p.grey(`${n.error} not checked`));
  return `${plural(results.length, 'link')} checked: ${parts.join(', ')}`;
}

export function expand(r, p) {
  const chain = r.redirects?.chain || [r.url, r.final_url];
  const lines = [`${p.bold('Goes to:')} ${r.final_url}`];
  if (chain.length > 1) {
    lines.push(`${plural(chain.length - 1, 'hop')}${r.redirects?.via_shortener ? ' (starts at a link shortener)' : ''}:`);
    chain.forEach((u, i) => lines.push(`  ${p.dim(String(i + 1).padStart(2))}. ${u}`));
  } else {
    lines.push(p.dim('No redirects.'));
  }
  const sig = topSignals(r.signals, 3);
  if (sig.length) lines.push('Worth knowing:', ...sig.map(s => `  - ${s.detail}`));
  lines.push(p.dim(`Run "scanify ${r.final_url}" for a verdict on where it lands.`));
  return lines.join('\n');
}

export function domain(r, p) {
  const lines = [`${verdict(r.recommendation, p)}  ${p.dim(`risk ${r.risk_score ?? '?'}/100`)}  ${r.host || r.domain}`];
  const facts = [];
  if (r.age_days != null) facts.push(`registered ${plural(r.age_days, 'day')} ago${r.registered_at ? ` (${String(r.registered_at).slice(0, 10)})` : ''}`);
  if (r.registrar) facts.push(`registrar ${r.registrar}`);
  if (r.resolves === false) facts.push('does not resolve');
  if (r.tls) facts.push(r.tls.valid && r.tls.matches_host ? 'certificate valid' : 'certificate problem');
  if (r.abused_tld) facts.push('often-abused ending');
  if (facts.length) lines.push(`  ${facts.join(', ')}`);
  if (r.brand?.impersonates) lines.push(`  Imitates: ${brandName(r.brand.impersonates)}`);
  const sig = topSignals(r.signals);
  if (sig.length) lines.push('  Why:', ...sig.map(s => `    - ${s.detail}`));
  const s = sightings(r.sightings);
  if (s) lines.push(p.dim(`  ${s}`));
  return lines.join('\n');
}

// /check/login and /check/payment.
export function page(r, p, intent) {
  const lines = [`${verdict(r.recommendation, p)}  ${r.advice || ''}`.trimEnd()];
  const b = r.brand || {};
  if (b.expected) {
    lines.push(`  ${b.expected}: ${b.verified === true ? 'the page is on its own domain' : b.verified === false
      ? `the page is NOT on its domains (${(b.official_domains || []).slice(0, 4).join(', ')})` : 'Scanify does not know its domains'}`);
  }
  if (b.page_claims && b.page_claims !== b.expected) lines.push(`  The page says it is: ${b.page_claims}`);
  if (r.page?.checked) {
    const asks = Object.entries(r.page.asks_for || {}).map(([k, n]) => `${k.replace(/_/g, ' ')}${n > 1 ? ` x${n}` : ''}`);
    lines.push(`  Page: "${r.page.title || 'untitled'}"${asks.length ? `, asks for ${asks.join(', ')}` : ''}${r.page.form_targets?.length ? `; forms send to ${r.page.form_targets.join(', ')}` : ''}`);
  }
  if (r.warnings?.length) lines.push('  Warnings:', ...r.warnings.map(w => `    - ${w.detail}`));
  for (const n of r.notes || []) lines.push(p.dim(`  ${n}`));
  const word = intent === 'pay' ? 'pay here' : 'sign in here';
  lines.push(r.safe_to_enter ? p.green(`  OK to ${word}.`) : p.red(p.bold(`  Don't ${word}.`)));
  return lines.join('\n');
}

export function usage(r, p) {
  if (r.plan === 'anonymous') {
    return [
      `${p.bold('Plan:')} no key (limited per IP address)`,
      `  ${r.rate_limit?.per_minute ?? 5} checks a minute, ${r.rate_limit?.per_day ?? 50} a day`,
      p.dim('  A free key raises that: https://scanify.to/app#/developers, then "scanify key <your key>"'),
    ].join('\n');
  }
  const q = r.requests || {};
  const lines = [`${p.bold('Plan:')} ${r.plan}`];
  if (q.limit != null) lines.push(`  Used ${(q.used ?? 0).toLocaleString('en-US')} of ${q.limit.toLocaleString('en-US')} this month${q.resets_at ? `, resets ${String(q.resets_at).slice(0, 10)}` : ''}`);
  if (r.rate_limit?.per_minute) lines.push(`  ${r.rate_limit.per_minute} requests a minute, up to ${r.batch_size} links per batch`);
  if (r.key?.name) lines.push(p.dim(`  Key: ${r.key.name}`));
  return lines.join('\n');
}
