#!/usr/bin/env node
// Scans a whole project and prints a score card that is safe to share, then the private details.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { basename, join, relative, resolve } from 'node:path';
import { RULES, checkFile, describe, envHasSecrets, isEnvFile, isTestFile, sqlTables } from './lib/rules.mjs';
import { findSecrets } from './lib/secrets.mjs';
import { git, isIgnored, loadConfig, projectInfo, readText, slash } from './lib/project.mjs';
import { checkContent, patchAdditions, skipPath } from './lib/gitscan.mjs';
import { AREAS, readiness } from './lib/ready.mjs';

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i === -1 ? null : args[i + 1]; };
const dataDir = opt('--data');
const json = args.includes('--json');
const target = args.find((a, i) => !a.startsWith('--') && args[i - 1] !== '--data') || '.';
const root = resolve(target);
if (!existsSync(root)) {
  console.error(`ProdProof: folder not found: ${target}`);
  process.exit(2);
}

const BUILD = ['dist', 'build', 'out', '.next/static', '.output/public', 'public/build', '.vercel/output/static'];
const NEVER = /(^|\/)(node_modules|\.git|vendor|\.venv|venv|__pycache__|\.next|\.nuxt|\.output|\.svelte-kit|\.turbo|\.vercel|coverage)$/;

function walk(dir, { all = false } = {}, out = []) {
  let items = [];
  try { items = readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const it of items) {
    if (out.length >= 50000) return out;
    const p = join(dir, it.name);
    if (it.isDirectory()) { if (all || !NEVER.test(slash(p))) walk(p, { all }, out); }
    else if (it.isFile()) out.push(slash(relative(root, p)));
  }
  return out;
}

const inGit = git(root, ['rev-parse', '--is-inside-work-tree'])?.trim() === 'true';
const z = (s) => (s || '').split('\0').filter(Boolean);
const tracked = new Set(inGit ? z(git(root, ['ls-files', '-z'])) : []);
const inBuild = (f) => BUILD.some((b) => f.startsWith(`${b}/`));
const allPaths = (inGit ? [...new Set([...tracked, ...z(git(root, ['ls-files', '-z', '-o', '--exclude-standard']))])] : walk(root)).filter((f) => !inBuild(f) && !/(^|\/)(node_modules|vendor)\//.test(f));
const files = allPaths.filter((f) => !skipPath(f));
for (const f of ['.claude/settings.local.json', ...readdirSync(root).filter((n) => isEnvFile(n))]) if (existsSync(join(root, f)) && !files.includes(f)) files.push(f);

const found = [];
const project = projectInfo(root);

// Table protection can live in a later migration, so read all SQL first.
const alreadySecured = new Set();
for (const f of files.filter((n) => n.endsWith('.sql'))) {
  const t = sqlTables(readText(join(root, f)) || '');
  for (const s of [...t.secured, ...t.dropped]) alreadySecured.add(s);
}
const supabase = project.supabase || files.some((f) => /(^|\/)supabase\//.test(f));

const texts = new Map();
let scanned = 0;
for (const f of files) {
  const text = readText(join(root, f));
  if (text === null) continue;
  scanned++;
  if (!isEnvFile(f)) texts.set(f, text);
  found.push(...checkFile(f, text, { project, alreadySecured, supabase }));
  if (tracked.has(f) && isEnvFile(f)) found.push(...checkContent(f, text, {}));
}

const envFiles = files.filter((f) => isEnvFile(f) && existsSync(join(root, f)));
const exposed = inGit ? envFiles.find((f) => envHasSecrets(readText(join(root, f)) || '') && git(root, ['check-ignore', '--no-index', f]) === null) : null;
if (exposed) found.push({ rule: 'env-not-ignored', path: '.gitignore', detail: exposed, id: 'gitignore' });

// What visitors really download.
let built = 0;
for (const b of BUILD) {
  if (!existsSync(join(root, b))) continue;
  for (const f of walk(join(root, b), { all: true }).filter((n) => /\.(js|mjs|html?|json|map|css)$/.test(n))) {
    const text = readText(join(root, f), 15 * 1024 * 1024);
    if (text === null) continue;
    built++;
    for (const s of findSecrets(text)) found.push({ rule: 'secret-in-build', detail: s.name, path: f, id: s.hash });
  }
}

// Secrets that were deleted from the code but are still in old commits.
let history = 0;
if (inGit) {
  const known = new Set(found.map((f) => f.id));
  const patch = git(root, ['log', '--all', '-p', '--no-color', '--no-ext-diff', '--no-renames', '--src-prefix=a/', '--dst-prefix=b/', '-U0', '--max-count=2000'], { timeout: 60000, maxBuffer: 256 * 1024 * 1024 });
  history = patch === null ? -1 : 1;
  const seen = new Set();
  for (const [f, text] of patchAdditions(patch || '')) {
    if (skipPath(f)) continue;
    for (const s of findSecrets(text)) {
      if (known.has(s.hash) || seen.has(s.hash) || (s.name === 'Webhook signing secret' && isTestFile(f))) continue;
      seen.add(s.hash);
      found.push({ rule: 'secret-in-history', detail: s.name, path: f, id: s.hash });
    }
  }
}

const config = loadConfig(root);
const live = found.filter((f) => !isIgnored(f, config, join(root, f.path)));
const ignored = found.length - live.length;

// The first problem of a kind costs its full weight, repeats cost less.
const count = {};
let score = 100;
for (const f of live) {
  count[f.rule] = (count[f.rule] || 0) + 1;
  score -= count[f.rule] === 1 ? RULES[f.rule].weight : 5;
}
score = Math.max(0, score);
const grade = score === 100 ? 'A+' : score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

let blocked = 0;
if (dataDir) {
  try { blocked = readFileSync(join(dataDir, 'blocks.jsonl'), 'utf8').split('\n').filter(Boolean).length; } catch { /* nothing blocked yet */ }
}

const deps = [];
for (const [f, text] of texts) {
  if (/(^|\/)package\.json$/.test(f)) {
    try { const p = JSON.parse(text); deps.push(...Object.keys({ ...p.dependencies, ...p.devDependencies })); } catch { /* not valid JSON */ }
  } else if (/(^|\/)(requirements[\w.-]*\.txt|pyproject\.toml|Pipfile)$/.test(f)) deps.push(...(text.match(/^[\s"']*[A-Za-z][\w.-]+/gm) || []).map((d) => d.replace(/[\s"']/g, '')));
}
const ready = readiness(texts, allPaths, deps, live);
const needed = ready.filter((r) => r.status !== 'not needed');
const ok = needed.filter((r) => r.status === 'ok');

if (json) {
  console.log(JSON.stringify({ leaks: { score, grade, findings: live.map(({ rule, path, line, detail }) => ({ rule, title: RULES[rule].title, path, line, detail, fix: RULES[rule].fix })) }, ready: { found: ok.length, needed: needed.length, checks: ready }, scanned, built, ignored, blocked }, null, 2));
} else {
  const areas = [
    ['Keys in code', ['secret-in-code', 'admin-key-in-browser', 'browser-ai-client', 'public-env-secret']],
    ['Database and login', ['supabase-no-rls', 'supabase-rls-off', 'supabase-open-policy', 'firebase-open-rules', 'sql-injection', 'weak-password-hash']],
    ['Git and .env', ['env-in-git', 'env-not-ignored', 'secret-in-history']],
    ['Built website', ['secret-in-build']],
  ];
  const W = 46;
  const row = (s = '') => `│ ${s.padEnd(W)} │`;
  const meter = (part) => '█'.repeat(Math.round(part * 14)) + '░'.repeat(14 - Math.round(part * 14));
  const status = (name, rules) => {
    const n = live.filter((f) => rules.includes(f.rule)).length;
    if (n) return `✗ ${n} to fix`;
    if (name === 'Built website' && !built) return '- no build found';
    if (name === 'Git and .env' && !inGit) return '- not a git repo';
    return '✓ clear';
  };
  const pillar = (a) => {
    const all = needed.filter((r) => r.area === a);
    if (!all.length) return row(`  ${a.padEnd(22)}- not needed`);
    const n = all.filter((r) => r.status === 'ok').length;
    return row(`  ${a.padEnd(22)}${meter(n / all.length)}  ${n}/${all.length}`);
  };
  console.log([
    `┌${'─'.repeat(W + 2)}┐`,
    row('PRODPROOF'),
    row(),
    row(`LEAKS                   ${meter(score / 100)}  ${score} ${grade}`),
    ...areas.map(([name, rules]) => row(`  ${name.padEnd(22)}${status(name, rules)}`)),
    row(),
    row(`32 LAUNCH CHECKS        ${meter(needed.length ? ok.length / needed.length : 1)}  ${ok.length}/${needed.length}`),
    ...AREAS.map(pillar),
    ...(blocked ? [row(), row(`Mistakes stopped so far: ${blocked}`)] : []),
    `└${'─'.repeat(W + 2)}┘`,
  ].join('\n'));
  console.log(`\nDetails for ${basename(root)} (private, do not share)`);
  console.log('\nLEAKS');
  if (!live.length) console.log('Nothing found.');
  const order = [...live].sort((a, b) => RULES[b.rule].weight - RULES[a.rule].weight);
  const shown = new Set();
  order.slice(0, 50).forEach((f, i) => {
    console.log(`${i + 1}. ${describe(f)}\n   ${f.path}${f.line ? `:${f.line}` : ''}`);
    if (!shown.has(f.rule)) console.log(`   Fix: ${RULES[f.rule].fix}`);
    shown.add(f.rule);
  });
  if (order.length > 50) console.log(`...and ${order.length - 50} more`);
  console.log('\nLAUNCH CHECKS (signs in the code, not proof)');
  const mark = { ok: '✓', missing: '✗', problem: '✗', ask: '?', 'not needed': '-' };
  for (const r of ready) {
    const extra = r.status === 'ok' ? r.where : r.status === 'problem' ? `problem in ${r.where}` : r.status === 'missing' ? r.note || 'not found' : r.status === 'ask' ? r.note : 'not needed here';
    console.log(`${mark[r.status]} ${String(r.n).padStart(2)}. ${r.name}: ${extra}`);
  }
  const notes = [`${scanned} files checked`, built && `${built} built files checked`, ignored && `${ignored} ignored by .prodproof.json`, history === -1 && 'git history was too large to check', config.broken && '.prodproof.json is not valid JSON, so it was not used'].filter(Boolean);
  console.log(`\n${notes.join(', ')}.`);
  console.log('This reads files on this computer only. It cannot see the settings of your live database.');
}
process.exitCode = args.includes('--strict') && live.length ? 1 : 0;
