// The 32 launch checks. Each one looks for signs in the code. A sign is a hint, not proof:
// the fix skill has Claude read the code before it calls anything done.
import { isTestFile } from './rules.mjs';

export const AREAS = ['Fast', 'Smooth', 'Secure', 'Scale', 'Reliable'];

const has = (rx) => (c) => c.find(rx);
const LIKE = /\b(?:like|unlike|favou?rite|upvote|bookmark|toggleLike|follow)(?:s|d|Count|Button)?\b/i;
const SQL_CALL = 'await\\s+[^;\\n]{0,80}(?:prisma\\.|supabase[^;\\n]{0,80}\\.from\\(|\\bdb\\.|\\.findOne\\(|\\.findUnique\\(|\\.query\\()';
const LOOP_QUERY = new RegExp(`(?:for\\s*(?:await\\s*)?\\([^)]{0,200}\\)\\s*\\{[^}]{0,300}${SQL_CALL})|(?:\\.map\\(\\s*async[^}]{0,300}${SQL_CALL})`);

// needs: does this check apply to the app? sign: where was it found? bad: a sign of trouble.
export const CHECKS = [
  { n: 1, area: 'Fast', name: 'Caching (Redis or similar)', needs: (c) => c.db && c.server, sign: has(/\b(?:ioredis|createClient\(\s*\{\s*url:\s*process\.env\.REDIS|@upstash\/redis|@vercel\/kv|unstable_cache|cacheLife|cacheTag|lru_cache|cache_page|from redis|import redis)\b|["']use cache["']|export const revalidate\s*=|from ["']redis["']/) },
  { n: 2, area: 'Fast', name: 'Search debounce', needs: (c) => c.ui && c.find(/type=["']search|onSearch|setSearch|setQuery\(|placeholder=["'][^"']{0,80}search/i), sign: has(/debounce|useDeferredValue/i) },
  { n: 3, area: 'Fast', name: 'Lazy-loaded images', needs: (c) => c.images, sign: has(/loading=["'{]+\s*["']?lazy|next\/image|NuxtImg|astro:assets/) },
  { n: 4, area: 'Fast', name: 'WebP or AVIF images', needs: (c) => c.images, sign: (c) => c.find(/\.(?:webp|avif)\b|image\/webp|next\/image|\bsharp\b|format\(["']webp/) || c.file(/\.(webp|avif)$/i) },
  { n: 5, area: 'Fast', name: 'Pagination', needs: (c) => c.db && c.find(/\.select\(|findMany|\bSELECT\b|\.find\(|getDocs/i), sign: has(/\.range\(|\.limit\(|\blimit\s+(?:\$|\?|\d|:)|\bcursor\b|\btake:|paginat|pageSize|perPage|startAfter/i) },
  { n: 6, area: 'Fast', name: 'No queries inside loops (N+1)', needs: (c) => c.db, bad: has(LOOP_QUERY) },
  { n: 7, area: 'Fast', name: 'Brotli compression', needs: (c) => c.ui || c.server, sign: (c) => c.host || c.find(/brotli|compression\(\)|\bencode\s+(?:zstd|br|gzip)|CompressionPlugin|BrotliMiddleware/i) },

  { n: 8, area: 'Smooth', name: 'Skeleton loaders', needs: (c) => c.ui && c.dynamic, sign: (c) => c.find(/skeleton|shimmer|animate-pulse/i) || c.file(/(^|\/)loading\.(t|j)sx$/) },
  { n: 9, area: 'Smooth', name: 'Instant (optimistic) likes', needs: (c) => c.ui && c.dynamic && c.find(LIKE), sign: has(/useOptimistic|onMutate|optimistic/i) },
  { n: 10, area: 'Smooth', name: 'No layout shift', needs: (c) => c.images, sign: has(/<(?:img|video|Image)\b[^>]{0,500}\bwidth=|aspect-(?:ratio|square|video|\[)|next\/image/) },
  { n: 11, area: 'Smooth', name: 'Fits every screen', needs: (c) => c.ui, sign: has(/@media[^{]{0,200}(?:min|max)-width|@container|\b(?:sm|md|lg):[a-z-]+|width\s*[<>]=?\s*\d+(?:px|rem)/) },
  { n: 12, area: 'Smooth', name: 'Empty states', needs: (c) => c.ui && c.dynamic, sign: has(/\.length\s*===?\s*0|!\w+(?:\.\w+)*\??\.length|empty-?state|\{#if\s+!|\{:else\}[^<]{0,80}<[^>]{1,200}>\s*No\s/i) },
  { n: 13, area: 'Smooth', name: 'Smooth page transitions', needs: (c) => c.ui, sign: has(/startViewTransition|view-transition|ViewTransition|AnimatePresence|framer-motion|motion\/react|transition:\s*[a-z]|\btransition-(?:all|opacity|transform)/) },

  { n: 14, area: 'Secure', name: 'Argon2id password hashing', needs: (c) => c.passwords, sign: has(/argon2/i), hint: (c) => c.find(/bcrypt|scrypt/i) && 'uses bcrypt or scrypt, which is still acceptable; Argon2id is stronger' },
  { n: 15, area: 'Secure', name: 'API keys stay on the server', needs: () => true, bad: (c) => c.leak(['secret-in-code', 'public-env-secret', 'admin-key-in-browser', 'browser-ai-client', 'env-in-git', 'secret-in-build']) },
  { n: 16, area: 'Secure', name: 'Roles checked on the server', needs: (c) => c.auth && c.db, sign: has(/create\s+policy|requireRole|hasRole|hasPermission|checkPermission|\brole\s*[!=]==?\s*["']|request\.auth\.(?:uid|token)|@Roles\(|permission_classes|\bcasl\b/i) },
  { n: 17, area: 'Secure', name: 'No SQL injection', needs: (c) => c.db, bad: (c) => c.leak(['sql-injection']) },
  { n: 18, area: 'Secure', name: 'Rate limits', needs: (c) => c.server, sign: has(/rate-?_?limit|slowapi|throttle(?:r|Guard)|limiter/i) },
  { n: 19, area: 'Secure', name: 'Safe login cookies', needs: (c) => c.auth && c.find(/cookies\(\)|res\.cookie\(|Set-Cookie|express-session|set_cookie\(|localStorage\.setItem\(\s*["'][^"']{0,60}(?:token|session|jwt)/i), sign: has(/httpOnly:\s*true|HttpOnly|httponly=True/), bad: has(/localStorage\.setItem\(\s*["'][^"']{0,60}(?:token|session|jwt)|httpOnly:\s*false/i) },

  { n: 20, area: 'Scale', name: 'More copies can run together', needs: (c) => c.server && c.db, sign: (c) => c.host || c.find(/\bnew Pool\(|createPool|pgbouncer|pooler|pool_size|replicas:|connectionLimit/i) },
  { n: 21, area: 'Scale', name: 'Heavy work in a queue', needs: (c) => c.server && c.find(/sendEmail|sendMail|resend\.emails|sgMail|\bsharp\(|ffmpeg|puppeteer|playwright\.chromium|generatePdf/i), sign: has(/bullmq|inngest|trigger\.dev|qstash|pg-?boss|graphile-worker|celery|SQSClient|waitUntil\(|cloud-?tasks|pgmq/i) },
  { n: 22, area: 'Scale', name: 'Nothing kept in server memory', needs: (c) => c.server, bad: has(/multer\.diskStorage|dest:\s*["']\.?\/?uploads|\bsessions?\s*=\s*(?:new Map\(|\{\s*\})|MemoryStore|session\(\s*\{(?![^}]{0,500}store)[^}]{0,500}secret/) },
  { n: 23, area: 'Scale', name: 'Load balancer and health check', needs: (c) => c.server, sign: (c) => c.host || c.find(/["'/](?:healthz?|readyz|livez|health-?check)["'/]?/i) },
  { n: 24, area: 'Scale', name: 'Circuit breaker', needs: (c) => c.server && c.outside, sign: has(/circuit-?_?breaker|opossum|cockatiel|pybreaker/i) },
  { n: 25, area: 'Scale', name: 'No double payments', needs: (c) => c.payments, sign: has(/idempoten/i) },

  { n: 26, area: 'Reliable', name: 'Automatic backups', needs: (c) => c.db, sign: has(/pg_dump|mysqldump|mongodump|\bbackup\b/i), ask: 'Your database host may do this. Check that it is on, and try one restore.' },
  { n: 27, area: 'Reliable', name: 'Structured logs', needs: (c) => c.server, sign: has(/\bpino\b|winston|structlog|loguru|JSON\.stringify\(\s*\{\s*(?:level|severity)|\bevlog\b/) },
  { n: 28, area: 'Reliable', name: 'OpenTelemetry tracing', needs: (c) => c.server, sign: has(/opentelemetry|@vercel\/otel/i) },
  { n: 29, area: 'Reliable', name: 'Timeouts on outside calls', needs: (c) => c.server && (c.outside || c.db), sign: has(/AbortSignal\.timeout|AbortController|statement_timeout|\btimeout\s*[:=]\s*[\d(]/i) },
  { n: 30, area: 'Reliable', name: 'Integration tests', needs: (c) => c.server || c.dynamic, sign: (c) => c.file(/(^|\/)(e2e|integration|playwright|cypress)(\/|[.-])|\.(e2e|integration)\.(t|j)sx?$/i) || c.inTests(/supertest|@playwright\/test|testcontainers|TestClient\(|\brequest\(app\)/) },
  { n: 31, area: 'Reliable', name: 'Automatic rollback', needs: (c) => c.server, sign: has(/rollback(?!\s*;)(?=[^\n]{0,200}(?:deploy|release|vercel|undo|version|run:))|rollout undo|canary|blue-?green|auto_rollback/i), ask: 'Your host may offer this. Check that a bad deploy goes back by itself.' },
  { n: 32, area: 'Reliable', name: 'P95 speed is measured', needs: (c) => c.server || c.ui, sign: has(/\bp95\b|histogram|percentile|quantile|@vercel\/speed-insights|web-vitals|onLCP/i) },
];

const COMMENT = /^\s*(?:\/\/|#(?!\w+\s*\{)|\*|<!--).*$/gm;

// files: Map(path -> text). leaks: findings from the leak scan.
export function readiness(files, allPaths, deps, leaks) {
  let code = [...files].filter(([p]) => !/\.(md|mdx|txt|rst|lock|svg|csv)$|(^|\/)(package|tsconfig|composer)\.json$|(^|\/)\.claude\//i.test(p)).map(([p, t]) => [p, t.replace(COMMENT, '')]);
  const isTest = ([p]) => isTestFile(p) || /(^|\/)playwright\.config\./.test(p);
  const tests = code.filter(isTest);
  code = code.filter((f) => !isTest(f));
  code.push(['package dependencies', deps.map((d) => `"${d}"`).join('\n')]);
  const cache = new Map();
  const c = {
    find(rx) {
      if (!cache.has(rx)) cache.set(rx, code.find(([, t]) => t.search(rx) !== -1)?.[0] ?? null);
      return cache.get(rx);
    },
    inTests: (rx) => tests.find(([, t]) => rx.test(t))?.[0] ?? null,
    file: (rx) => allPaths.find((p) => rx.test(p)) ?? null,
    leak: (rules) => leaks.find((f) => rules.includes(f.rule))?.path ?? null,
  };
  c.ui = c.file(/\.(jsx|tsx|vue|svelte|html?|astro)$/);
  c.server = c.file(/(^|\/)(api|server|functions)\/.*\.(m?[jt]s|py|go|rb|php)$|(^|\/)route\.(m?[jt]s)$|\+server\.[jt]s$/) || c.find(/["'](?:express|fastify|hono|koa|@nestjs\/core)["']|FastAPI\(|Flask\(|django|["']use server["']/);
  c.db = c.file(/\.prisma$|(^|\/)supabase\/|(^|\/)migrations\/.*\.sql$|firestore\.rules$/) || c.find(/@supabase\/|["'](?:pg|postgres|mysql2|mongoose|mongodb|drizzle-orm|@prisma\/client|better-sqlite3|firebase|firebase-admin)["']|sqlalchemy|psycopg|firebase\/(?:firestore|database)/i);
  c.dynamic = c.find(/\bfetch\(|useQuery|useSWR|axios|supabase|getDocs|onSnapshot/);
  c.images = c.file(/\.(png|jpe?g|webp|avif|gif)$/i) && c.ui || c.find(/<img\b|<Image\b|<NuxtImg/);
  c.auth = c.find(/signIn|signUp|logIn|\blogin\b|getUser\(|getSession|next-auth|better-auth|@clerk|supabase\.auth|firebase\/auth|passport|jsonwebtoken/i);
  c.passwords = c.find(/bcrypt|argon2|scrypt|pbkdf2|password_?hash|hash_?password/i) || c.leak(['weak-password-hash']);
  c.payments = c.find(/["'](?:stripe|razorpay|@paddle\/[\w-]+|cashfree-pg|@polar-sh\/sdk|@lemonsqueezy\/[\w.-]+)["']|import stripe|import razorpay|paymentIntents|checkout\.sessions/i);
  c.outside = c.payments || c.find(/fetch\(\s*[`"']https?:\/\/|axios|["'](?:openai|@anthropic-ai\/sdk|@google\/genai|resend|twilio)["']|requests\.(?:get|post)\(|httpx/);
  c.host = c.file(/(^|\/)(vercel\.json|netlify\.toml|wrangler\.(toml|jsonc?)|fly\.toml|render\.yaml|railway\.(json|toml)|app\.yaml)$/) || c.find(/@vercel\/|@netlify\/|@cloudflare\/|@opennextjs\/cloudflare/);

  return CHECKS.map((k) => {
    const base = { n: k.n, area: k.area, name: k.name };
    if (!k.needs(c)) return { ...base, status: 'not needed' };
    const bad = k.bad?.(c);
    if (bad) return { ...base, status: 'problem', where: bad };
    if (!k.sign) return { ...base, status: 'ok', where: 'no sign of trouble' };
    const where = k.sign(c);
    if (where) return { ...base, status: 'ok', where };
    return k.ask ? { ...base, status: 'ask', note: k.ask } : { ...base, status: 'missing', note: k.hint?.(c) || undefined };
  });
}
