// Password cracking estimator. Splits a password into the cheapest set of
// guesses an attacker could make, and measures each part in bits (doublings of work).
// Runs entirely in the page: nothing here makes a network request or stores anything.
{
const log2 = Math.log2;
const LEET = {'4':'a','@':'a','8':'b','(':'c','3':'e','6':'g','9':'g','1':'i','!':'i','|':'l','0':'o','$':'s','5':'s','7':'t','+':'t','2':'z'};
const ROWS = ['`1234567890-=', ' qwertyuiop[]\\', " asdfghjkl;'", ' zxcvbnm,./'];
const SHIFT = {}; [...'~!@#$%^&*()_+{}|:"<>?'].forEach((c, i) => SHIFT[c] = [..."`1234567890-=[]\\;',./"][i]);
const ENDINGS = ['1', '!', '.', '?', '!!', '@', '#', '*', '$', '!!!', '?!', '01'];
const KEYS = {}; ROWS.forEach((r, y) => [...r].forEach((c, x) => { if (c !== ' ') KEYS[c] = [x + (y > 1 ? (y - 1) * .4 : 0), y]; }));

let rank = null;            // word -> {rank, list}
const LISTS = [['passwords', 0], ['names', 1], ['words', 1], ['wiki', 1.5], ['surnames', 1.5], ['diceware', 0]];

function load(lists) {
  rank = new Map();
  for (const [list, extra] of LISTS) lists[list].split(' ').forEach((w, i) => {
    // These two lists aren't ordered by popularity: every word costs the same.
    const bits = list === 'diceware' ? log2(7776) : list === 'names' ? log2(4932) : log2(i + 1) + extra;
    const had = rank.get(w);
    if (!had || bits < had.bits) rank.set(w, {bits, rank: i + 1, list});
  });
}

const choose = (n, k) => { let r = 1; for (let i = 1; i <= k; i++) r = r * (n - k + i) / i; return r; };
function caseBits(t) {
  const U = (t.match(/\p{Lu}/gu) || []).length, L = (t.match(/\p{Ll}/gu) || []).length;
  if (!U) return 0;
  if (!L || /^\P{Lu}*\p{Lu}\P{Lu}*$/u.test(t) && (/^\p{Lu}/u.test(t) || /\p{Lu}$/u.test(t))) return 1;
  let s = 0; for (let i = 1; i <= Math.min(U, L); i++) s += choose(U + L, i);
  return log2(s) + 1;
}

function word(token) {
  const low = token.toLowerCase(), found = [];
  const look = (w, swaps, back) => {
    const hit = rank.get(w);
    if (hit) found.push({type: hit.list === 'passwords' ? 'common' : /names/.test(hit.list) ? 'name' : 'word',
      word: w, rank: hit.rank, list: hit.list, swaps, back, caps: caseBits(token), base: hit.bits,
      bits: hit.bits + caseBits(token) + swaps.length + (back ? 1 : 0)});
  };
  const forms = [[low, []]];
  if (low.length > 3 && /[a-z]/.test(low)) for (const one of ['i', 'l']) {
    const swaps = new Set();
    const plain = [...low].map(c => { const to = c === '1' ? one : LEET[c]; if (to) swaps.add(c + to); return to || c; }).join('');
    if (swaps.size) forms.push([plain, [...swaps]]);
  }
  for (const [w, s] of forms) { look(w, s, false); const r = [...w].reverse().join(''); if (r !== w && !s.length && w.length > 3) look(r, s, true); }
  return found.sort((a, b) => a.bits - b.bits)[0];
}

const thisYear = new Date().getFullYear();
const yearBits = y => log2(Math.max(20, Math.abs(y - thisYear)));
function date(t) {
  const m = t.match(/^(\d{1,4})([\/.\-_ ])(\d{1,2})\2(\d{1,4})$/);
  let sets = [];
  if (m) sets = [[m[1], m[3], m[4]]];
  else if (/^\d{8}$/.test(t)) sets = [[t.slice(0, 2), t.slice(2, 4), t.slice(4)], [t.slice(0, 4), t.slice(4, 6), t.slice(6)]];
  else if (/^\d{6}$/.test(t)) sets = [[t.slice(0, 2), t.slice(2, 4), t.slice(4)], [t.slice(0, 2), t.slice(2, 4), t.slice(4)].reverse()];
  for (const [a, b, c] of sets) for (const [ys, p, q] of [[c, +a, +b], [a, +b, +c]]) {
    if (ys.length !== 2 && ys.length !== 4) continue;
    const y = ys.length === 4 ? +ys : +ys + (+ys > (thisYear + 5) % 100 ? 1900 : 2000);
    if (y < 1900 || y > 2050 || !((p >= 1 && p <= 31 && q >= 1 && q <= 12) || (q >= 1 && q <= 31 && p >= 1 && p <= 12))) continue;
    return {type: 'date', bits: log2(365) + yearBits(y) + (m ? 2 : 0), year: y};
  }
}
function sequence(t) {
  const c = [...t].map(x => x.codePointAt(0)), d = c[1] - c[0];
  if (Math.abs(d) !== 1 || !/^(\d+|[a-z]+|[A-Z]+)$/.test(t) || c.some((v, i) => i && v - c[i - 1] !== d)) return;
  return {type: 'sequence', bits: (/[a01zA9]/.test(t[0]) ? 2 : /\d/.test(t[0]) ? log2(10) : log2(26)) + log2(t.length) + (d < 0 ? 1 : 0)};
}
function keyboard(t) {
  let turns = 0, last = '';
  const k = [...t.toLowerCase()].map(c => KEYS[SHIFT[c] || c]);
  if (k.some(p => !p)) return;
  for (let i = 1; i < k.length; i++) {
    const dx = k[i][0] - k[i - 1][0], dy = k[i][1] - k[i - 1][1];
    if (Math.abs(dy) > 1 || Math.abs(dx) > 1 || (!dx && !dy)) return;
    const dir = Math.sign(Math.round(dx * 2)) + ',' + dy;
    if (dir !== last) { turns++; last = dir; }
  }
  if (turns > t.length / 2) return;
  return {type: 'keyboard', bits: log2(47) + log2(t.length) + turns * log2(5) + caseBits(t)};
}
function pool(t) {
  return (/[a-z]/.test(t) ? 26 : 0) + (/[A-Z]/.test(t) ? 26 : 0) + (/\d/.test(t) ? 10 : 0) +
    (/[ -\/:-@\[-`{-~]/.test(t) ? 33 : 0) + (/[^ -~]/.test(t) ? 100 : 0);
}

function analyze(pw, depth = 0) {
  const ch = [...pw], n = ch.length;
  if (!n) return {bits: 0, parts: [], others: [], tested: 0, join: 0};
  let tested = 0;  // candidate matches weighed
  const best = Array.from({length: n + 1}, () => []);  // best[end][count] = {bits, part, prev}
  best[0][0] = {bits: 0};
  for (let j = 1; j <= n; j++) for (let i = 0; i < j; i++) {
    const t = ch.slice(i, j).join(''), len = j - i, got = [];
    const add = m => m && got.push(m);
    if (len > 2 && len < 30) add(word(t));
    if (len > 2) { add(sequence(t)); }
    if (len > 3) add(keyboard(t));
    if (len > 5 && len < 11) add(date(t));
    if (/^(19\d\d|20[0-4]\d)$/.test(t)) add({type: 'year', bits: yearBits(+t)});
    if (len > 1 && /^\d+$/.test(t)) add({type: 'number', bits: len * log2(10)});
    add({type: 'random', bits: len * log2(pool(t))});
    if (j === n && i > 2 && ENDINGS.includes(t)) add({type: 'ending', bits: log2(ENDINGS.indexOf(t) + 2)});
    if (len === 1 && i && j < n && /[ \-_.,+*:;\/|~=#&]/.test(t) && /[\p{L}\d]/u.test(ch[i - 1]) && /[\p{L}\d]/u.test(ch[j])) add({type: 'separator', bits: 3});
    if (len > 2 && depth < 2) {
      const r = t.match(/^(.+?)\1+$/su);
      if (r) { const c = [...t].length / [...r[1]].length;
        if (c > 2 || [...r[1]].length > 2) add({type: 'repeat', unit: r[1], count: c, bits: analyze(r[1], depth + 1).bits + log2(c)}); }
    }
    tested += got.length;
    for (const m of got) for (const k in best[i]) {
      // Each extra part costs the attacker more structure to try.
      const glue = m.type === 'separator', k2 = +k + (glue ? 0 : 1);
      const bits = best[i][k].bits + m.bits + (glue ? 0 : (i ? 1 : 0) + log2(k2));
      if (!best[j][k2] || bits < best[j][k2].bits) best[j][k2] = {bits, i, k: +k, part: {...m, token: t, i, j}};
    }
  }
  // Trace back the cheapest split for each possible number of parts.
  const splits = Object.keys(best[n]).map(k => {
    const parts = [];
    for (let j = n, c = k; j > 0;) { const s = best[j][c]; parts.unshift(s.part); j = s.i; c = s.k; }
    return tidy(parts, best[n][k].bits);
  }).sort((a, b) => a.bits - b.bits);
  const seen = new Set(), others = splits.filter(s => { const key = s.parts.map(p => p.j).join(); return !seen.has(key) && seen.add(key); });
  return {...others[0], others: others.slice(1), tested};
}
function tidy(parts, bits) {
  parts = parts.map(p => ({...p}));
  // Neighbouring runs with no pattern read as one part.
  for (let x = 0; x < parts.length - 1;) {
    const a = parts[x], b = parts[x + 1], c = parts[x + 2], R = p => p && p.type === 'random';
    const take = R(a) && R(b) ? 2 : R(a) && b.type === 'separator' && R(c) ? 3 : 0;
    if (!take) { x++; continue; }
    const m = parts.slice(x, x + take);
    parts.splice(x, take, {type: 'random', i: a.i, j: m[take - 1].j, token: m.map(p => p.token).join(''), bits: m.reduce((s, p) => s + p.bits, 0)});
  }
  // Using the same separator again gives the attacker nothing new to guess.
  const seen = new Set();
  for (const p of parts) if (p.type === 'separator') { if (seen.has(p.token)) { bits -= p.bits; p.bits = 0; } seen.add(p.token); }
  return {bits, parts, join: Math.max(0, bits - parts.reduce((s, p) => s + p.bits, 0))};
}

// The scoring rules from the original Python app, for comparison.
function checklist(pw) {
  const has = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9\s]/].map(r => r.test(pw));
  const size = has[0] * 26 + has[1] * 26 + has[2] * 10 + has[3] * 33, L = [...pw].length;
  const score = (L < 8 ? 0 : L < 12 ? 2 : 4) + has.filter(Boolean).length, entropy = size ? L * log2(size) : 0;
  const verdict = score >= 8 && entropy >= 60 ? 'Very strong' : score >= 6 ? 'Strong' : score >= 4 ? 'Moderate' : score >= 2 ? 'Weak' : 'Very weak';
  return {verdict, entropy, rules: [L >= 12, ...has]};
}
const level = b => b < 20 ? 0 : b < 33 ? 1 : b < 47 ? 2 : b < 57 ? 3 : 4;
self.Engine = {size: () => rank.size, load, analyze, checklist, level, pool};
}
