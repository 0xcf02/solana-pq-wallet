#!/usr/bin/env node
// Render docs/WHITEPAPER.md from docs/whitepaper/WHITEPAPER.src.md (second
// review: every figure from a regenerated artifact, and a CI check that fails
// when the paper's numbers disagree with the committed JSON).
//
// * `{{key}}` is replaced by the fact `key` of scripts/whitepaper-facts.mjs;
//   an unknown key fails.
// * Every other number in the prose (outside code, links and tokens) with four
//   or more digits, a thousands separator or a decimal point must be either
//   an exempt form (a year, a date, a version, a section, SIMD/RFC/FIPS/SP
//   numbers) or listed in docs/whitepaper/literals.json with its source:
//   figures quoted from external sources. Anything else fails, so a number
//   typed by hand cannot enter the paper unnoticed.
//
// Usage: node scripts/render-whitepaper.mjs          (write docs/WHITEPAPER.md)
//        node scripts/render-whitepaper.mjs --check  (CI: fail if it differs)
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { facts, format } from './whitepaper-facts.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(root, 'docs', 'whitepaper', 'WHITEPAPER.src.md');
const OUT = join(root, 'docs', 'WHITEPAPER.md');
const LITERALS = join(root, 'docs', 'whitepaper', 'literals.json');
const HEADER =
  '<!-- Generated from docs/whitepaper/WHITEPAPER.src.md by scripts/render-whitepaper.mjs.\n' +
  '     Edit the source; every figure comes from a committed artifact (scripts/whitepaper-facts.mjs). -->\n\n';

const src = readFileSync(SRC, 'utf8');
const all = facts();
const used = new Set();
const errors = [];

const rendered = src.replace(/\{\{([\w.\-]+)\}\}/g, (_, key) => {
  if (!(key in all)) {
    errors.push(`unknown fact {{${key}}}`);
    return `{{${key}}}`;
  }
  used.add(key);
  return format(all[key]);
});

// Literal numbers in the prose of the source (tokens, code and links removed).
const literals = JSON.parse(readFileSync(LITERALS, 'utf8'));
const allowed = new Set(Object.keys(literals.allowed));
const prose = src
  .replace(/```[\s\S]*?```/g, (m) => m.replace(/[^\n]/g, ' '))
  .replace(/\$\$[\s\S]*?\$\$/g, (m) => m.replace(/[^\n]/g, ' '))
  .replace(/`[^`\n]*`/g, ' ')
  .replace(/\{\{[\w.\-]+\}\}/g, ' ')
  .replace(/<https?:[^>]+>/g, ' ')
  .replace(/\]\([^)]+\)/g, ']')
  .replace(/https?:\/\/\S+/g, ' ');
const NUM = /(?<![\w.\-/#])(\d{1,3}(?:,\d{3})+|\d{4,}|\d+\.\d+)(?![\w])/g;
for (const [lineNo, line] of prose.split('\n').entries()) {
  for (const m of line.matchAll(NUM)) {
    const n = m[1];
    const before = line.slice(0, m.index);
    const after = line.slice(m.index + n.length);
    // A year; a dated reference (2026-12-16); a dotted version (0.18.4).
    if (/^(19|20)\d\d$/.test(n) || /^-\d\d-\d\d/.test(after) || /^\.\d/.test(after)) continue;
    // Standard and proposal numbers.
    if (/(SIMD-|RFC |FIPS |SP 800-)$/.test(before)) continue;
    // Section, table and version numbers: a heading, or a reference such as
    // "Sections 5.5, 8.2", "Table 13.1", "§8.1", "version 3.0".
    if (/^\d{1,2}\.\d{1,2}$/.test(n)) {
      if (/^#+ $/.test(before)) continue;
      if (/(Sections?|Tables?|§|Appendix|[Vv]ersions?|License|BSL)( \|)?\s*(\d{1,2}(\.\d{1,2})*(-\d{1,2}(\.\d{1,2})*)?,?\s*(and\s+|or\s+)?)*$/.test(before)) continue;
    }
    if (allowed.has(n)) continue;
    errors.push(`line ${lineNo + 1}: literal number "${n}" is neither a fact token nor listed in docs/whitepaper/literals.json`);
  }
}

const output = HEADER + rendered;
if (errors.length) {
  for (const e of errors) console.error(e);
  console.error(`${errors.length} problem(s); nothing written`);
  process.exit(1);
}
if (process.argv.includes('--check')) {
  const committed = readFileSync(OUT, 'utf8');
  if (committed !== output) {
    const a = committed.split('\n');
    const b = output.split('\n');
    const i = a.findIndex((l, k) => l !== b[k]);
    console.error(`docs/WHITEPAPER.md is stale: first difference at line ${i + 1}\n  committed: ${a[i]}\n  rendered:  ${b[i]}`);
    console.error('run: node scripts/render-whitepaper.mjs');
    process.exit(1);
  }
  console.log(`docs/WHITEPAPER.md matches its source and ${used.size} facts from committed artifacts`);
} else {
  writeFileSync(OUT, output);
  console.log(`wrote docs/WHITEPAPER.md (${used.size} facts)`);
}
