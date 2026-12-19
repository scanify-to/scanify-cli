// Find the links in a block of text: an email, a chat message, a README.
// http(s) links and bare domains, in the order they appear, without repeats.
const LINK = /\bhttps?:\/\/[^\s<>"'`()[\]{}]+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?:\/[^\s<>"'`()[\]{}]*)?/gi;

// Endings that look like a domain but almost never are one in prose or code.
const NOT_A_TLD = /\.(js|ts|jsx|tsx|json|md|txt|png|jpe?g|gif|svg|webp|css|html?|yml|yaml|lock|log|py|rb|go|rs|sh|exe|dll|zip)$/i;

export function findLinks(text, max = Infinity) {
  const src = String(text || '');
  const out = [];
  const seen = new Set();
  for (const m of src.matchAll(LINK)) {
    let u = m[0].replace(/[.,;:!?'"*_)\]]+$/, '');
    if (src[m.index - 1] === '@') continue; // the domain of an email address
    const bare = !/^https?:\/\//i.test(u);
    if (bare && NOT_A_TLD.test(u.split('/')[0])) continue; // file names such as index.js
    const key = u.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(u);
    if (out.length >= max) break;
  }
  return out;
}
