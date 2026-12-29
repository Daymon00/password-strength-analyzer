// Run with: node --test
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

globalThis.self = globalThis;
for (const file of ['words.js', 'engine.js']) (0, eval)(fs.readFileSync(path.join(__dirname, '..', file), 'utf8'));
Engine.load(WORDS);
const LEVEL = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];
const rate = pw => LEVEL[Engine.level(Engine.analyze(pw).bits)];
const types = pw => Engine.analyze(pw).parts.map(p => p.type);

test('common passwords are very weak even when they pass complexity rules', () => {
  for (const pw of ['Password1234!', 'P@ssw0rd', 'Summer2024!']) assert.equal(rate(pw), 'Very weak', pw);
});
test('random words and random characters are very strong', () => {
  for (const pw of ['correct horse battery staple', 'vK7#pQ2!xR9m']) assert.equal(rate(pw), 'Very strong', pw);
});
test('patterns are recognised', () => {
  assert.deepEqual(types('Summer2024!'), ['common', 'year', 'ending']);
  assert.deepEqual(types('12/05/1998'), ['date']);
  assert.deepEqual(types('abcabcabc'), ['repeat']);
});
test('parts and structure add up to the total', () => {
  for (const pw of ['$0ccer#Mike87', 'plum-otter-violin-kettle']) {
    const r = Engine.analyze(pw), sum = r.parts.reduce((s, p) => s + p.bits, 0) + r.join;
    assert.ok(Math.abs(sum - r.bits) < 1e-9, pw);
  }
});
test('the checklist matches the original app', () => {
  assert.equal(Engine.checklist('Password1234!').verdict, 'Very strong');
  assert.equal(Engine.checklist('correct horse battery staple').verdict, 'Moderate');
});
test('an empty password has no cost', () => assert.equal(Engine.analyze('').bits, 0));
