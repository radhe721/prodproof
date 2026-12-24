// Just enough shell reading to know what a command writes, adds, commits or pushes.
import { homedir } from 'node:os';
import { resolve } from 'node:path';

// Drops heredoc bodies from the command and returns them with the file they are written to.
export function splitHeredocs(command) {
  const lines = command.split('\n');
  const kept = [];
  const docs = [];
  for (let i = 0; i < lines.length; i++) {
    kept.push(lines[i]);
    const m = lines[i].match(/<<-?\s*(["']?)([A-Za-z_][\w-]*)\1/);
    if (!m) continue;
    const body = [];
    let j = i + 1;
    while (j < lines.length && lines[j].trim() !== m[2]) body.push(lines[j++]);
    docs.push({ target: writeTargets(lines[i])[0] || null, body: body.join('\n') });
    i = j;
  }
  return { command: kept.join('\n'), docs };
}

const unquote = (s) => s.replace(/^(["'])([\s\S]*)\1$/, '$2');

export function writeTargets(command) {
  const out = [];
  for (const m of command.matchAll(/(?<![<>&\d=-])>{1,2}\s*("[^"]+"|'[^']+'|[^\s;&|<>()]+)/g)) out.push(unquote(m[1]));
  for (const m of command.matchAll(/\btee\s+(?:-a\s+|--append\s+)?("[^"]+"|'[^']+'|[^\s;&|<>()]+)/g)) out.push(unquote(m[1]));
  for (const m of command.matchAll(/\b(?:Set-Content|Add-Content|Out-File)\b[^;|\n]*?(?:-(?:Literal)?(?:File)?Path\s+)?("[^"]+"|'[^']+'|[^\s;&|<>()-][^\s;&|<>()]*)/gi)) out.push(unquote(m[1]));
  return out.filter((t) => t !== '/dev/null');
}

// Splits into simple commands, each a list of words. Quotes are respected.
export function simpleCommands(command) {
  const cmds = [];
  let words = [];
  let cur = '';
  let started = false;
  let quote = null;
  const endWord = () => { if (started) words.push(cur); cur = ''; started = false; };
  const endCmd = () => { endWord(); if (words.length) cmds.push(words); words = []; };
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (quote) {
      if (c === quote) quote = null;
      else if (c === '\\' && quote === '"' && i + 1 < command.length) cur += command[++i];
      else cur += c;
    } else if (c === '"' || c === "'") { quote = c; started = true; }
    else if (c === '\\' && command[i + 1] === '\n') i++;
    else if (c === '\\' && i + 1 < command.length && /[\s"'\\$&|;()]/.test(command[i + 1])) { cur += command[++i]; started = true; }
    else if (/[;&|\n(){}]/.test(c)) endCmd();
    else if (/\s/.test(c)) endWord();
    else { cur += c; started = true; }
  }
  endCmd();
  return cmds;
}

const home = (p) => p.replace(/^~(?=\/|$)/, homedir());

// Git steps in order, each with the folder it runs in.
export function gitSteps(command, cwd) {
  const steps = [];
  let dir = cwd;
  for (let words of simpleCommands(command)) {
    while (words.length && (/^[A-Za-z_]\w*=/.test(words[0]) || ['sudo', 'command', 'time', 'then', 'do', 'else'].includes(words[0]))) words = words.slice(1);
    if (['cd', 'pushd', 'Set-Location'].includes(words[0])) {
      dir = resolve(dir, home(words[1] || '~'));
      continue;
    }
    if (!/(^|[\\/])git(\.exe)?$/.test(words[0] || '')) continue;
    let where = dir;
    let i = 1;
    while (words[i]?.startsWith('-')) {
      if (words[i] === '-C') where = resolve(where, home(words[++i] || '.'));
      else if (words[i] === '-c') i++;
      i++;
    }
    if (['add', 'stage', 'commit', 'push'].includes(words[i])) steps.push({ action: words[i] === 'stage' ? 'add' : words[i], args: words.slice(i + 1), dir: where });
  }
  return steps;
}

// Commands whose whole purpose is to put a secret in a safe store.
const VAULT = /\b(supabase\s+secrets\s+set|gh\s+secret\s+set|vercel\s+env\s+add|netlify\s+env:set|wrangler\s+(?:pages\s+)?secret|fly(?:ctl)?\s+secrets\s+(?:set|import)|railway\s+variables|heroku\s+config:set|doppler\s+secrets\s+set|aws\s+(?:secretsmanager|ssm)|gcloud\s+secrets|az\s+keyvault|firebase\s+functions:(?:secrets|config):set|convex\s+env\s+set|eas\s+(?:secret|env):create)\b/;
export const storesSecret = (command) => VAULT.test(command);
