// Reads what we need to know about the user's project. No network, no writes.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { sqlTables } from './rules.mjs';

export const CONFIG = '.prodproof.json';
export const slash = (p) => p.split(sep).join('/');

export function git(cwd, args, opts = {}) {
  const r = spawnSync('git', ['-c', 'core.quotepath=off', ...args], { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 20000, windowsHide: true, ...opts });
  return r.status === 0 && !r.error ? r.stdout : null;
}

export function readText(path, max = 1024 * 1024) {
  try {
    const st = statSync(path);
    if (!st.isFile() || st.size > max) return null;
    const buf = readFileSync(path);
    return buf.subarray(0, 8000).includes(0) ? null : buf.toString('utf8');
  } catch {
    return null;
  }
}

function up(from, test) {
  for (let d = resolve(from); ; d = dirname(d)) {
    if (test(d)) return d;
    if (dirname(d) === d) return null;
  }
}

export function projectInfo(dir) {
  const pkgDir = up(dir, (d) => existsSync(join(d, 'package.json')));
  let deps = {};
  try {
    const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));
    deps = { ...pkg.dependencies, ...pkg.devDependencies };
  } catch { /* no readable package.json */ }
  const has = (...names) => names.some((n) => Object.keys(deps).some((d) => d === n || (n.endsWith('/') && d.startsWith(n))));
  // Vite and CRA apps are browser-only, unless a server framework is on top.
  const server = has('next', 'nuxt', 'astro', '@sveltejs/kit', '@remix-run/', '@react-router/', '@tanstack/react-start', '@tanstack/start', 'express', 'fastify', 'hono', 'koa', 'electron');
  return { browserOnly: has('vite', 'react-scripts', '@vue/cli-service') && !server, supabase: has('@supabase/') };
}

export function supabaseContext(dir, except = null) {
  const root = up(dir, (d) => existsSync(join(d, 'supabase')));
  const alreadySecured = new Set();
  if (root) {
    const mig = join(root, 'supabase', 'migrations');
    let files = [];
    try { files = readdirSync(mig).filter((f) => f.endsWith('.sql')); } catch { /* no migrations yet */ }
    for (const f of files) {
      if (join(mig, f) === except) continue; // the file being edited speaks for itself
      const t = sqlTables(readText(join(mig, f)) || '');
      for (const s of t.secured) alreadySecured.add(s);
    }
  }
  return { alreadySecured };
}

// { "ignore": [{ "rule": "browser-ai-client", "path": "src/byok/*" }] }
export function loadConfig(dir) {
  const root = up(dir, (d) => existsSync(join(d, CONFIG)));
  if (!root) return { root: null, ignore: [] };
  try {
    const { ignore = [] } = JSON.parse(readFileSync(join(root, CONFIG), 'utf8'));
    return { root, ignore: ignore.filter((i) => i && typeof i.path === 'string' && i.path) };
  } catch {
    return { root, ignore: [], broken: true };
  }
}

export function isIgnored(finding, config, absPath) {
  if (!config.root || !absPath) return false;
  const rel = slash(relative(config.root, absPath));
  return config.ignore.some((i) => {
    if (i.rule && i.rule !== finding.rule) return false;
    const rx = i.path.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*');
    return new RegExp(`^${rx}$`).test(rel);
  });
}
