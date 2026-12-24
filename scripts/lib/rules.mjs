// All checks on one file. Pure: text and context in, findings out.
import { findSecrets, looksReal } from './secrets.mjs';

export const RULES = {
  'secret-in-code': {
    title: 'Secret key in code',
    fix: 'Put the value in .env (or .env.local), read it on the server with an environment variable, and make sure .env is in .gitignore.',
    weight: 40,
  },
  'secret-in-command': {
    title: 'Secret key typed into a command',
    fix: 'Put the value in .env and use the variable name in the command (for example "$STRIPE_SECRET_KEY"). Commands can be saved in .claude/settings.local.json and end up on GitHub.',
    weight: 40,
  },
  'public-env-secret': {
    title: 'Secret in a public environment variable',
    fix: 'Variables with this prefix are copied into the browser bundle. Remove the prefix and use the key only in server code (an API route, server action or edge function) that the browser calls.',
    weight: 40,
  },
  'admin-key-in-browser': {
    title: 'Supabase admin key used in browser code',
    fix: 'The service_role / secret key skips Row Level Security. Use the anon or publishable key in the browser, and move admin work to a server route.',
    weight: 40,
  },
  'browser-ai-client': {
    title: 'AI key sent to the browser',
    fix: 'dangerouslyAllowBrowser puts your API key in every visitor\'s browser. Call the AI provider from a server route and let the browser call that route.',
    weight: 40,
  },
  'supabase-no-rls': {
    title: 'Supabase table without Row Level Security',
    fix: 'Anyone with your public key could read or change this table. In the same SQL add "alter table <name> enable row level security;" and then policies for who may read and write, usually "auth.uid() = user_id".',
    weight: 30,
  },
  'supabase-rls-off': {
    title: 'Row Level Security turned off',
    fix: 'Keep RLS on. If a query returns nothing, add a policy for the users who need the rows instead of turning protection off.',
    weight: 30,
  },
  'supabase-open-policy': {
    title: 'Supabase policy lets anyone change data',
    fix: 'Replace "true" with a real condition such as "auth.uid() = user_id". "using (true)" is only fine for "for select" on data that is meant to be public.',
    weight: 30,
  },
  'firebase-open-rules': {
    title: 'Firebase rules open to everyone',
    fix: 'Require a signed-in owner, for example "allow read, write: if request.auth != null && request.auth.uid == userId;". Time-limited test mode is also open to everyone.',
    weight: 30,
  },
  'sql-injection': {
    title: 'User input pasted into SQL',
    fix: 'Pass values separately: query("select * from users where id = $1", [id]), or use the ORM. Never build SQL with quotes around a variable.',
    weight: 30,
  },
  'weak-password-hash': {
    title: 'Password stored with a fast hash',
    fix: 'MD5 and SHA are quick to guess. Use Argon2id from a maintained library (npm "argon2", Python "argon2-cffi"), or let a managed login service handle passwords.',
    weight: 30,
  },
  'env-in-git': {
    title: 'Environment file going into git',
    fix: 'Add .env* to .gitignore, keep an .env.example with empty values, and run "git rm --cached <file>" if it is already tracked. If it was ever pushed, replace the keys.',
    weight: 40,
  },
  'secret-in-build': {
    title: 'Secret key inside the built website',
    fix: 'Visitors can already download this. Replace the key at the provider now, then move it to server code and rebuild.',
    weight: 60,
  },
  'secret-in-history': {
    title: 'Secret key in git history',
    fix: 'Deleting the line is not enough, because old commits keep it. Replace the key at the provider.',
    weight: 25,
  },
  'env-not-ignored': {
    title: '.env is not in .gitignore',
    fix: 'Add ".env*" and "!.env.example" to .gitignore.',
    weight: 10,
  },
};

const PREFIX = '(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)';
const PUBLIC_ENV = new RegExp(`(?<![A-Za-z0-9_])(${PREFIX}_[A-Z0-9_]+)(?![A-Za-z0-9_])`, 'g');
const SECRET_NAME = /(?:_|^)(?:SECRET|SECRET_KEY|CLIENT_SECRET|API_SECRET|SERVICE_ROLE|SERVICE_ROLE_KEY|SERVICE_KEY|PRIVATE_KEY|PASSWORD|DATABASE_URL|DB_URL|POSTGRES_URL|MONGO_URI|MONGODB_URI|REDIS_URL)$/;
const PROVIDER_KEY = /(?:_|^)(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|DEEPSEEK|OPENROUTER|REPLICATE|XAI|GROK|PERPLEXITY|TOGETHER|COHERE|ELEVENLABS|RESEND|SENDGRID)_(?:API_)?(?:KEY|TOKEN)$/;

export const isSecretPublicEnv = (name) => {
  const bare = name.replace(new RegExp(`^${PREFIX}_`), '');
  return SECRET_NAME.test(bare) || PROVIDER_KEY.test(bare);
};

const norm = (p) => String(p).replace(/\\/g, '/');
const base = (p) => norm(p).split('/').pop();

export const isEnvExample = (p) => /^\.env.*\.(example|sample|template|dist|defaults?)$|^(example|sample|template)\.env$|^env\.example$/i.test(base(p));
export const isEnvFile = (p) => (/^\.env(\..+)?$/.test(base(p)) || /^\.dev\.vars/.test(base(p)) || /\.env$/.test(base(p))) && !isEnvExample(p);
export const isTestFile = (p) => /(^|\/)([\w-]+-)?(tests?|__tests__|e2e|spec|cypress)\/|\.(test|spec|e2e)\.\w+$|(^|\/)test_[^/]*\.py$/.test(p);
const isDoc = (p) => /\.(md|mdx|markdown|txt|rst|adoc)$/i.test(p);

// Does an env file hold anything private? Settings such as VITE_API_URL are fine to commit.
export function envHasSecrets(text) {
  return text.split('\n').some((line) => {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*["']?([^"'\s#]+)/);
    if (!m) return false;
    if (findSecrets(line).length) return true;
    if (new RegExp(`^${PREFIX}_`).test(m[1]) || !/(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|SERVICE_ROLE)/i.test(m[1])) return false;
    return m[2].length >= 16 && !/^(true|false|\d+|https?:.*|\/.*|\.\/.*)$/i.test(m[2]) && looksReal(m[2]);
  });
}
const isSql = (p) => /\.sql$/i.test(p);

// The code that follows any comments at the top of a file.
function afterComments(text) {
  let s = text.slice(0, 20000).trimStart();
  while (s.startsWith('//') || s.startsWith('/*')) {
    const end = s.startsWith('//') ? s.indexOf('\n') + 1 : s.indexOf('*/') + 2;
    if (end < 2) return '';
    s = s.slice(end).trimStart();
  }
  return s;
}

// Replaces block comments with spaces, so that positions and line numbers stay the same.
function blankBlockComments(text) {
  let out = '';
  let at = 0;
  for (;;) {
    const start = text.indexOf('/*', at);
    const end = start === -1 ? -1 : text.indexOf('*/', start + 2);
    if (end === -1) return out + text.slice(at);
    out += text.slice(at, start) + text.slice(start, end + 2).replace(/[^\n]/g, ' ');
    at = end + 2;
  }
}

// Is this file certain to reach the browser? When unsure, say no: a false alarm costs trust.
export function isBrowserFile(path, text, project = {}) {
  const p = norm(path);
  if (/\.(server|test|spec|stories)\.[a-z]+$|\+(page|layout)\.server\.|\+server\.|(^|\/)(node_modules|supabase\/functions|netlify\/functions|functions|api|server)\//.test(p)) return false;
  if (/^["']use client["']/.test(afterComments(text))) return true;
  if (/(^|\/)(public|static|www)\/.*\.(js|mjs|html?)$/.test(p)) return true;
  if (/\.html?$/.test(p) && /<script/i.test(text)) return true;
  return Boolean(project.browserOnly) && /(^|\/)src\/.*\.(jsx?|tsx?|mjs|vue|svelte)$/.test(p);
}

const stripSqlComments = (sql) => blankBlockComments(sql.replace(/--[^\n]*/g, (m) => ' '.repeat(m.length)));
const IDENT = '(?:"[^"]+"|[A-Za-z_][\\w$]*)';
const TABLE = `(?:(${IDENT})\\s*\\.\\s*)?(${IDENT})`;
const clean = (s) => (s || 'public').replace(/"/g, '').toLowerCase();
const key = (schema, table) => `${clean(schema)}.${clean(table)}`;

export function sqlTables(sql) {
  const s = stripSqlComments(sql);
  const created = new Map();
  for (const m of s.matchAll(new RegExp(`create\\s+(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?${TABLE}(?=[\\s(])`, 'gi'))) {
    if (clean(m[1]) === 'public') created.set(key(m[1], m[2]), m.index);
  }
  const secured = new Set();
  for (const m of s.matchAll(new RegExp(`alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${TABLE}\\s+(?:enable|force)\\s+row\\s+level\\s+security`, 'gi'))) secured.add(key(m[1], m[2]));
  const dropped = new Set();
  for (const m of s.matchAll(new RegExp(`drop\\s+table\\s+(?:if\\s+exists\\s+)?${TABLE}`, 'gi'))) dropped.add(key(m[1], m[2]));
  // "do $$ ... enable row level security" loops and event triggers secure tables by name at run time.
  const dynamic = /execute[\s\S]{0,200}enable\s+row\s+level\s+security/i.test(s);
  return { created, secured, dropped, dynamic };
}

export function checkSql(sql, { alreadySecured = new Set() } = {}) {
  const out = [];
  const s = stripSqlComments(sql);
  const { created, secured, dynamic } = sqlTables(sql);
  if (!dynamic) {
    for (const [name, index] of created) {
      if (!secured.has(name) && !alreadySecured.has(name)) out.push({ rule: 'supabase-no-rls', index, detail: name, id: name });
    }
  }
  for (const m of s.matchAll(new RegExp(`alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${TABLE}\\s+disable\\s+row\\s+level\\s+security`, 'gi'))) {
    if (clean(m[1]) === 'public') out.push({ rule: 'supabase-rls-off', index: m.index, detail: key(m[1], m[2]), id: key(m[1], m[2]) });
  }
  for (const m of s.matchAll(/create\s+policy\s+("[^"]+"|\w+)\s+on\s+([\s\S]*?)(?:;|$)/gi)) {
    const body = m[2];
    const action = (body.match(/\bfor\s+(all|select|insert|update|delete)\b/i)?.[1] || 'all').toLowerCase();
    const roles = body.match(/\bto\s+([\w",\s]+?)(?=\s+(?:using|with)\b|\s*$)/i)?.[1] || 'public';
    if (/^\s*"?(service_role|postgres|supabase_admin)"?\s*$/i.test(roles)) continue;
    if (['all', 'update', 'delete'].includes(action) && /\busing\s*\(\s*\(?\s*true\s*\)?\s*\)/i.test(body)) {
      out.push({ rule: 'supabase-open-policy', index: m.index, detail: m[1].replace(/"/g, ''), id: m[1] });
    }
  }
  return out;
}

function checkFirebase(path, text) {
  const out = [];
  if (/\.rules$/.test(path) && !/database\.rules$/.test(path)) {
    const s = blankBlockComments(text.replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length)));
    for (const m of s.matchAll(/\ballow\s+([a-z][a-z, \t]{0,60})(?:\s*:\s*if\s+([^;]{1,2000}))?;/g)) {
      const cond = (m[2] || 'true').trim();
      const writes = /\b(write|create|update|delete)\b/.test(m[1]);
      const open = /^\(?\s*true\s*\)?$/.test(cond);
      const testMode = /^request\.time\s*<\s*timestamp\.date\([^)]*\)$/.test(cond);
      if ((open && writes) || testMode) out.push({ rule: 'firebase-open-rules', index: m.index, detail: `allow ${m[1].trim()}`, id: m[1].trim() + cond });
    }
  }
  if (/database\.rules(\.json)?$/.test(path)) {
    for (const m of text.matchAll(/"\.write"\s*:\s*(?:true|"\s*(?:true|now\s*<\s*\d+)\s*")/g)) out.push({ rule: 'firebase-open-rules', index: m.index, detail: '.write: true', id: '.write' });
    const root = text.match(/"rules"\s*:\s*\{\s*(?:"\.write"\s*:[^,]+,\s*)?"\.read"\s*:\s*(?:true|"\s*(?:true|now\s*<\s*\d+)\s*")/);
    if (root) out.push({ rule: 'firebase-open-rules', index: root.index, detail: '.read: true at the root', id: '.read' });
  }
  return out;
}

const SQL_WORD = '(?:select\\s[^`]{0,1500}?\\sfrom|insert\\s+into|update\\s[^`]{0,300}?\\sset|delete\\s+from)\\b';
const JS_SQL = new RegExp('\\.(?:query|execute|raw|unsafe|exec|prepare|all|get|run|\\$queryRawUnsafe|\\$executeRawUnsafe)\\(\\s*`(\\s*' + SQL_WORD + '[^`]{0,4000})`', 'gi');
const PY_SQL = new RegExp('\\.(?:execute|executemany|raw)\\(\\s*(?:text\\()?f("""|"|\')(\\s*' + SQL_WORD + '[\\s\\S]{0,4000}?)\\1', 'gi');
const CONCAT_SQL = /\.(?:query|execute|raw|exec|prepare|all|get|run)\(\s*(["'])\s*(?:select|insert|update|delete)\b[^\n;]{0,400}?(?:=|like)\s*'?%?\1\s*\+/gi;
const USER_INPUT = /\b(?:req|request|params|searchParams|formData|body|input|queryStringParameters)\b/;
const WEAK_HASH = /createHash\(\s*["'](md5|sha-?1|sha-?256|sha-?512)["']\s*\)\s*\.update\([^)\n]{0,200}passw|hashlib\.(md5|sha1|sha256|sha512)\([^)\n]{0,200}passw|(?<![\w>:.])(md5|sha1)\(\s*\$\w*passw|CryptoJS\.(MD5|SHA1|SHA256|SHA512)\([^)\n]{0,200}passw/gi;

function checkCode(path, text) {
  const out = [];
  const js = /\.(jsx?|tsx?|mjs|cjs|vue|svelte)$/.test(path);
  const py = /\.py$/.test(path);
  if (!js && !py && !/\.php$/.test(path)) return out;
  const add = (rule, index, detail) => out.push({ rule, index, detail, id: detail + text.slice(index, index + 80) });
  // A value inside quotes, or one that comes straight from the request, is unsafe.
  // Other variables (a list of placeholders, a page size) are left alone.
  const unsafe = (sql, slot, quoted) => {
    const open = sql.replace(slot, (all, inner) => (/escap|saniti|quoteLiteral|quoteIdent/i.test(inner) ? '?' : all));
    return quoted.test(open) || [...open.matchAll(slot)].some((m) => USER_INPUT.test(m[1]));
  };
  if (js) for (const m of text.matchAll(JS_SQL)) if (unsafe(m[1], /\$\{([^}]+)\}/g, /'%?\$\{[^}]+\}%?'/)) add('sql-injection', m.index, '');
  if (py) for (const m of text.matchAll(PY_SQL)) if (unsafe(m[2], /\{([^}]+)\}/g, /'%?\{[^}]+\}%?'/)) add('sql-injection', m.index, '');
  for (const m of text.matchAll(CONCAT_SQL)) add('sql-injection', m.index, '');
  // Looking a password up in the Pwned Passwords list needs SHA-1 and is fine.
  if (!/pwnedpasswords/i.test(text)) for (const m of text.matchAll(WEAK_HASH)) add('weak-password-hash', m.index, (m[1] || m[2] || m[3] || m[4]).toUpperCase());
  return out;
}

const lineOf = (text, index) => {
  let n = 1;
  for (let i = text.indexOf('\n'); i !== -1 && i < index; i = text.indexOf('\n', i + 1)) n++;
  return n;
};

export function checkFile(path, text, ctx = {}) {
  const p = norm(path);
  const out = [];
  const env = isEnvFile(p);
  const browser = !env && isBrowserFile(p, text, ctx.project);

  if (env) {
    // Secrets belong in .env files, unless the variable name sends them to the browser.
    const lines = text.split('\n');
    let at = 0;
    for (const line of lines) {
      const m = line.match(new RegExp(`^\\s*(?:export\\s+)?(${PREFIX}_[A-Z0-9_]+)\\s*=\\s*(.*)$`));
      if (m && !isSecretPublicEnv(m[1]) && findSecrets(line).length) out.push({ rule: 'public-env-secret', index: at, detail: m[1], id: m[1] });
      at += line.length + 1;
    }
  } else {
    for (const s of findSecrets(text)) if (s.name !== 'Webhook signing secret' || !isTestFile(p)) out.push({ rule: 'secret-in-code', index: s.index, detail: s.name, id: s.hash });
  }

  if (!isDoc(p)) {
    const seen = new Set();
    for (const m of text.matchAll(PUBLIC_ENV)) {
      if (seen.has(m[1]) || !isSecretPublicEnv(m[1])) continue;
      seen.add(m[1]);
      out.push({ rule: 'public-env-secret', index: m.index, detail: m[1], id: m[1] });
    }
  }

  if (browser) {
    const admin = text.match(/\b(SUPABASE_SERVICE_ROLE(?:_KEY)?|SUPABASE_SERVICE_KEY|SUPABASE_SECRET_KEY)\b/);
    if (admin && !out.some((f) => f.rule === 'public-env-secret' && f.detail.includes(admin[1]))) {
      out.push({ rule: 'admin-key-in-browser', index: admin.index, detail: admin[1], id: admin[1] });
    }
  }
  if (/\.(jsx?|tsx?|mjs|cjs|vue|svelte|html?)$/.test(p)) {
    const ai = text.match(/dangerously(?:AllowBrowser|-allow-browser)["']?\s*:\s*true|anthropic-dangerous-direct-browser-access["']?\s*:\s*["']true/);
    if (ai) out.push({ rule: 'browser-ai-client', index: ai.index, detail: 'dangerouslyAllowBrowser', id: 'browser' });
  }

  if (isSql(p) && (ctx.supabase || ctx.project?.supabase || /(^|\/)supabase\//.test(p))) out.push(...checkSql(text, ctx));
  out.push(...checkFirebase(p, text), ...checkCode(p, text));

  return out.map((f) => ({ ...f, path: p, line: lineOf(text, f.index) }));
}

export const describe = (f) => `${RULES[f.rule].title}${f.detail ? ` (${f.detail})` : ''}`;
