// Checks what a git command is about to record or publish.
import { join, resolve } from 'node:path';
import { checkFile, envHasSecrets, isEnvFile } from './rules.mjs';
import { git, projectInfo, readText, supabaseContext } from './project.mjs';

const GIT_RULES = new Set(['secret-in-code', 'public-env-secret', 'env-in-git']);
const list = (out) => (out ? out.split('\0').filter(Boolean) : []);
const SKIP = /(^|\/)(node_modules|vendor)\/|(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|composer\.lock|Cargo\.lock)$|\.(png|jpe?g|gif|webp|avif|ico|pdf|zip|gz|mp4|mov|mp3|woff2?|ttf|wasm)$/i;

export const skipPath = (p) => SKIP.test(p);

export function checkContent(path, text, ctx) {
  if (isEnvFile(path)) {
    return envHasSecrets(text) ? [{ rule: 'env-in-git', detail: path, path, line: 1, id: path }] : [];
  }
  return checkFile(path, text, ctx).filter((f) => GIT_RULES.has(f.rule));
}

const ctxFor = (root) => ({ project: projectInfo(root), ...supabaseContext(root) });

const DIFF = ['--no-color', '--no-ext-diff', '--no-renames', '--src-prefix=a/', '--dst-prefix=b/', '-U0'];

// What `git add ...` would stage: new files in full, changed files as added lines only.
function addPlan(root, step) {
  const args = step.args.filter((a) => !a.startsWith('-'));
  const has = (long, short) => step.args.some((a) => long.includes(a) || new RegExp(`^-[A-Za-z]*${short}[A-Za-z]*$`).test(a));
  const force = has(['--force'], 'f');
  const all = has(['--all', '--no-ignore-removal'], 'A');
  const update = has(['--update'], 'u');
  if (!args.length && !all && !update) return { fresh: [], patch: '' };
  const cwd = args.length ? step.dir : root;
  const spec = args.length ? ['--', ...args] : [];
  const fresh = update ? [] : list(git(cwd, ['ls-files', '-z', '--full-name', '-o', ...(force ? [] : ['--exclude-standard']), ...spec]));
  return { fresh: fresh.filter((f) => !skipPath(f)).slice(0, 5000), patch: git(cwd, ['diff', ...DIFF, ...spec]) || '' };
}

// Added lines of a patch, grouped by file.
export function patchAdditions(patch) {
  const files = new Map();
  let path = null;
  let inHunk = false;
  for (const line of patch.split('\n')) {
    if (line.startsWith('diff --git ')) { path = null; inHunk = false; }
    else if (line.startsWith('@@ ')) inHunk = true;
    else if (!inHunk && line.startsWith('+++ ')) path = line === '+++ /dev/null' ? null : line.slice(4).replace(/^"?b\//, '').replace(/"?\t?$/, '');
    else if (inHunk && path && line.startsWith('+')) {
      if (!files.has(path)) files.set(path, []);
      files.get(path).push(line.slice(1));
    }
  }
  return new Map([...files].map(([f, lines]) => [f, lines.join('\n')]));
}

export function checkGitStep(step) {
  const top = git(step.dir, ['rev-parse', '--show-toplevel']);
  if (!top) return [];
  const root = resolve(top.trim());
  const ctx = ctxFor(root);
  const found = [];
  const scan = (path, text) => { if (text !== null && text !== undefined) found.push(...checkContent(path, text, ctx).map((f) => ({ ...f, abs: join(root, path) }))); };

  const scanPatch = (patch) => { for (const [f, text] of patchAdditions(patch || '')) if (!skipPath(f)) scan(f, text); };

  if (step.action === 'add') {
    const plan = addPlan(root, step);
    for (const f of plan.fresh) scan(f, readText(join(root, f)));
    scanPatch(plan.patch);
  } else if (step.action === 'commit') {
    scanPatch(git(root, ['diff', '--cached', ...DIFF]));
    if (step.args.some((a) => a === '--all' || /^-[A-Za-z]*a[A-Za-z]*$/.test(a))) scanPatch(git(root, ['diff', ...DIFF]));
  } else if (step.action === 'push' && !step.args.includes('--delete') && !step.args.includes('-d')) {
    // Every commit that no remote has yet, not only the newest version of each file.
    scanPatch(git(root, ['log', '-p', ...DIFF, '--max-count=500', 'HEAD', '--not', '--remotes']));
  }
  return found;
}
