#!/usr/bin/env node
// PreToolUse hook. Reads the tool call from stdin and denies it if it would create a leak.
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { RULES, checkFile, checkSql, describe, isEnvFile } from './lib/rules.mjs';
import { findSecrets } from './lib/secrets.mjs';
import { CONFIG, isIgnored, loadConfig, projectInfo, readText, supabaseContext } from './lib/project.mjs';
import { gitSteps, splitHeredocs, storesSecret, writeTargets } from './lib/shell.mjs';
import { checkGitStep } from './lib/gitscan.mjs';

function editedText(tool, input, before) {
  if (tool === 'Write') return input.content ?? '';
  if (tool === 'NotebookEdit') return `${before}\n${input.new_source ?? ''}`;
  let text = before;
  for (const e of input.edits ?? [input]) {
    const from = e.old_string ?? '';
    const to = e.new_string ?? '';
    if (from === '') text = to + text;
    else if (e.replace_all) text = text.split(from).join(to);
    else if (text.includes(from)) text = text.replace(from, () => to);
    else text += `\n${to}`; // Claude Code may match quotes loosely; still check the new text.
  }
  return text;
}

// Only problems this edit adds count, so Claude can still work on (and fix) a file that has old ones.
function newFindings(path, before, after, ctx) {
  const old = new Map();
  const key = (f) => `${f.rule}|${f.id}`;
  for (const f of checkFile(path, before, ctx)) old.set(key(f), (old.get(key(f)) || 0) + 1);
  return checkFile(path, after, ctx).filter((f) => {
    const n = old.get(key(f)) || 0;
    if (n) old.set(key(f), n - 1);
    return !n;
  });
}

function checkFileTool(tool, input, cwd) {
  const file = input.file_path ?? input.notebook_path;
  if (!file) return [];
  const abs = resolve(cwd, file);
  if (basename(abs) === CONFIG) return [{ rule: 'config', path: file }];
  const before = readText(abs, 5 * 1024 * 1024) ?? '';
  const ctx = { project: projectInfo(dirname(abs)), ...supabaseContext(dirname(abs), abs) };
  return newFindings(abs, before, editedText(tool, input, before), ctx).map((f) => ({ ...f, abs, path: file }));
}

function checkCommand(raw, cwd) {
  const found = [];
  const { command, docs } = splitHeredocs(raw);
  const targets = writeTargets(command);
  if (raw.includes(CONFIG) && (targets.some((t) => basename(t) === CONFIG) || new RegExp(`\\b(?:rm|mv|cp|sed\\s+-i|perl\\s+-\\w*i|touch|truncate|Remove-Item)\\b[^;&|\\n]*${CONFIG.replace(/\./g, '\\.')}`).test(command))) {
    found.push({ rule: 'config', path: CONFIG });
  }
  for (const d of docs) {
    if (d.target) {
      const abs = resolve(cwd, d.target);
      const ctx = { project: projectInfo(dirname(abs)), ...supabaseContext(dirname(abs), abs) };
      found.push(...newFindings(abs, readText(abs) ?? '', d.body, ctx).map((f) => ({ ...f, abs, path: d.target })));
    } else if (!storesSecret(command)) {
      for (const s of findSecrets(d.body)) found.push({ rule: 'secret-in-command', detail: s.name });
    }
  }
  const intoEnv = targets.length > 0 && targets.every((t) => isEnvFile(t));
  if (!intoEnv && !storesSecret(command)) {
    for (const s of findSecrets(command)) found.push({ rule: 'secret-in-command', detail: s.name });
  }
  for (const step of gitSteps(command, cwd)) found.push(...checkGitStep(step));
  return found;
}

function check({ tool_name: tool, tool_input: input = {}, cwd = process.cwd() }) {
  if (tool === 'Bash' || tool === 'PowerShell') return checkCommand(String(input.command ?? ''), cwd);
  if (/supabase/i.test(tool) && /__(apply_migration|execute_sql)$/.test(tool)) {
    const sql = String(input.query ?? input.sql ?? '');
    return checkSql(sql, supabaseContext(cwd)).map((f) => ({ ...f, path: 'the SQL sent to Supabase' }));
  }
  return checkFileTool(tool, input, cwd);
}

function reason(found) {
  if (found.some((f) => f.rule === 'config')) {
    return `ProdProof: ${CONFIG} decides what ProdProof ignores, so only the user may change it. Do not look for another way to edit it. If a block looks like a false alarm, show the user the exact entry and ask them to add it by hand.`;
  }
  const seen = new Set();
  const parts = [];
  for (const f of found) {
    const where = f.path ? ` in ${f.path}${f.line ? `:${f.line}` : ''}` : '';
    const head = `${describe(f)}${where}`;
    if (seen.has(head)) continue;
    seen.add(head);
    if (parts.length < 6) parts.push(`- ${head}\n  Fix: ${RULES[f.rule].fix}`);
  }
  const more = seen.size > 6 ? `\n- and ${seen.size - 6} more` : '';
  return `ProdProof blocked this before it happened.\n${parts.join('\n')}${more}\nDo it the safe way now, and tell the user in one plain sentence what was stopped. Do not hide the value by splitting, encoding or renaming it, and never repeat a key in your reply. If the user confirms this is a false alarm, they can add it to ${CONFIG} themselves: {"ignore":[{"rule":"${found[0].rule}","path":"<file>"}]}`;
}

// Counts blocks for the score card. Stores the rule and time only: no file names, no keys.
function remember(found) {
  const dir = process.env.CLAUDE_PLUGIN_DATA;
  if (!dir) return;
  try {
    mkdirSync(dir, { recursive: true });
    appendFileSync(join(dir, 'blocks.jsonl'), `${JSON.stringify({ at: new Date().toISOString(), rules: [...new Set(found.map((f) => f.rule))] })}\n`);
  } catch { /* counting is optional */ }
}

try {
  const event = JSON.parse(readFileSync(0, 'utf8'));
  const cwd = event.cwd || process.cwd();
  const configs = new Map();
  const found = check(event).filter((f) => {
    if (!f.abs) return true;
    const dir = dirname(f.abs);
    if (!configs.has(dir)) configs.set(dir, loadConfig(dir));
    return !isIgnored(f, configs.get(dir), f.abs);
  });
  if (found.length) {
    const real = found.filter((f) => f.rule !== 'config');
    if (real.length) remember(real);
    const first = real[0] ? `${describe(real[0])}${real.length > 1 ? ` and ${real.length - 1} more` : ''}` : `a change to ${CONFIG}`;
    process.stdout.write(JSON.stringify({
      systemMessage: `🛑 ProdProof blocked: ${first}`,
      hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason(found) },
    }));
  }
} catch (err) {
  // A bug here must not stop the user's work, but it must not be silent either.
  process.stdout.write(JSON.stringify({ systemMessage: `⚠️ ProdProof could not check this step (${err?.name || 'error'}). It was allowed.` }));
}
