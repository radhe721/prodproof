// Finds real-looking credentials in text. Never returns or prints the secret itself.
import { createHash } from 'node:crypto';

const B = '(?<![A-Za-z0-9_-])'; // left boundary
const E = '(?![A-Za-z0-9_-])';  // right boundary
const re = (body, flags = 'g') => new RegExp(B + '(' + body + ')' + E, flags);

// Each pattern matches a format that the provider itself treats as private.
// Public-by-design keys (Stripe pk_, Supabase anon/publishable, Razorpay rzp_ key IDs,
// Firebase web config) are left out on purpose.
const PATTERNS = [
  ['Anthropic API key', re('sk-ant-(?:api|admin|oat)\\d{2}-[A-Za-z0-9_-]{20,}')],
  ['OpenRouter API key', re('sk-or-v1-[a-f0-9]{40,}')],
  ['OpenAI API key', re('sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}')],
  ['OpenAI API key', re('sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}')],
  ['Stripe secret key', re('(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}')],
  ['Webhook signing secret', re('whsec_[A-Za-z0-9+/=]{24,}')],
  ['Supabase secret key', re('sb_secret_[A-Za-z0-9_-]{20,}')],
  ['Supabase access token', re('sbp_[a-f0-9]{40}')],
  ['AWS access key', re('(?:AKIA|ASIA)[A-Z2-7]{16}')],
  ['GitHub token', re('gh[pousr]_[A-Za-z0-9]{36,}')],
  ['GitHub token', re('github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{50,}')],
  ['GitLab token', re('glpat-[A-Za-z0-9_-]{20,}')],
  ['npm token', re('npm_[A-Za-z0-9]{36}')],
  ['Slack token', re('xox[abeprs]-[A-Za-z0-9-]{20,}')],
  ['Google OAuth client secret', re('GOCSPX-[A-Za-z0-9_-]{24,}')],
  ['SendGrid API key', re('SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{32,}')],
  ['Resend API key', re('re_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{20,}')],
  ['Hugging Face token', re('hf_[A-Za-z0-9]{30,}')],
  ['Groq API key', re('gsk_[A-Za-z0-9]{40,}')],
  ['xAI API key', re('xai-[A-Za-z0-9]{60,}')],
  ['Replicate token', re('r8_[A-Za-z0-9]{36,}')],
  ['Perplexity API key', re('pplx-[A-Za-z0-9]{40,}')],
  ['Telegram bot token', re('\\d{8,10}:AA[A-Za-z0-9_-]{32,34}')],
  ['Slack webhook URL', /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,})/g],
  ['Discord webhook URL', /(https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d{16,20}\/[A-Za-z0-9_-]{50,})/g],
  // Formats with no recognisable prefix: only counted next to the matching name.
  ['Razorpay key secret', /(?:razorpay[A-Za-z0-9_]{0,40}secret|key_secret|keySecret)["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9]{24})(?![A-Za-z0-9])/gi],
  ['AWS secret key', /aws_?secret_?(?:access_?)?key["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/gi],
];

const JWT = /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{10,})\.(eyJ[A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]{20,})/g;
const PEM = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----([\s\S]{40,}?)(?:-----END|$)/g;
const DB_URL = /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/"'`<>]{0,100}:([^\s@"'`<>]{1,200})@([^\s/"'`?:,<>]{1,200}))/gi;
const GOOGLE = re('AIza[A-Za-z0-9_-]{35}');

const PLACEHOLDER = /x{4,}|\*{3,}|\.{3}|your|example|placeholder|replace|changeme|change[-_]|dummy|sample|redacted|insert|<|\$\{|1234567|abcdef|todo/i;
const LOCAL_HOST = /^(localhost|127\.|0\.0\.0\.0|host\.docker\.internal|\[?::1|db$|postgres$|mysql$|mongo$|mongodb$|redis$|database$|.*\.(local|example|test)$|example\.)/i;

export function entropy(s) {
  const n = {};
  for (const c of s) n[c] = (n[c] || 0) + 1;
  return -Object.values(n).reduce((a, k) => a + (k / s.length) * Math.log2(k / s.length), 0);
}

export const looksReal = (s) => !PLACEHOLDER.test(s) && entropy(s) >= 3;

function jwtRole(payload) {
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    // Every local Supabase install has the same published demo key.
    return claims.iss === 'supabase-demo' ? 'demo' : claims.role;
  } catch {
    return undefined;
  }
}

// Returns [{ name, index, hash }]. `hash` only lets us tell two secrets apart.
export function findSecrets(text) {
  const out = [];
  const seen = new Set();
  const add = (name, value, index) => {
    if (seen.has(index)) return;
    seen.add(index);
    out.push({ name, index, hash: createHash('sha256').update(value).digest('hex').slice(0, 16) });
  };

  for (const [name, pattern] of PATTERNS) {
    for (const m of text.matchAll(pattern)) {
      if (looksReal(m[1])) add(name, m[1], m.index + m[0].indexOf(m[1]));
    }
  }
  for (const m of text.matchAll(JWT)) {
    if (jwtRole(m[2]) === 'service_role') add('Supabase service_role key', m[0], m.index);
  }
  for (const m of text.matchAll(PEM)) {
    if (looksReal(m[1])) add('Private key', m[1], m.index);
  }
  for (const m of text.matchAll(DB_URL)) {
    const [, url, password, host] = m;
    // Passwords such as "plane" or "secret" are defaults from a guide, not leaks.
    if (password.length < 10 || entropy(password) < 2.8 || LOCAL_HOST.test(host) || PLACEHOLDER.test(password) || /^(password|pass|pwd|secret|user|postgres|root|admin|\[.*\]|%.*|\$.*|\{.*)$/i.test(password)) continue;
    add('Database URL with password', url, m.index);
  }
  // Google keys share one format. A Firebase web key is public; a Gemini key is not.
  for (const m of text.matchAll(GOOGLE)) {
    const near = text.slice(Math.max(0, m.index - 300), m.index + 340);
    if (/gemini|generativelanguage|GoogleGenerativeAI|GoogleGenAI|google\/genai/i.test(near) && !/authDomain|messagingSenderId/.test(near) && looksReal(m[1])) {
      add('Gemini API key', m[1], m.index);
    }
  }
  return out.sort((a, b) => a.index - b.index);
}
