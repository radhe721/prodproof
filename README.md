# ProdProof

**A Claude Code plugin that blocks leaked API keys and open databases before they are written, and checks your app against 32 launch rules.**

![Code that would put an OpenAI key in the browser, and the message ProdProof shows when it blocks it](assets/blocked.png)

AI writes working apps quickly. It also puts secret keys in browser code, creates Supabase tables that anyone can read, and forgets rate limits. If you are not a developer, you may never notice.

ProdProof does three things:

1. **Blocks.** Before Claude writes a file or runs a command, ProdProof checks it. A dangerous step is stopped, and Claude is told the safe way to do it.
2. **Guides.** Claude gets 32 rules for apps that are fast, smooth, secure, able to grow and reliable, and applies the ones that fit what you are building.
3. **Scores.** One command shows how close your app is to launch, in a box you can share.

## Install

In Claude Code:

```
/plugin marketplace add radhe721/prodproof
/plugin install prodproof@prodproof
```

Restart Claude Code. You need [Node.js](https://nodejs.org) 18 or newer, because the checks run on it. There is nothing to configure.

## Use

Blocking and guidance work by themselves. For the rest:

| Command | What it does |
|---|---|
| `/prodproof:check` | Finds leaks and scores the app on the 32 checks |
| `/prodproof:fix` | Fixes what was found, most urgent first |
| `/prodproof:fix secure` | Works on one area: fast, smooth, secure, scale or reliable |

![A ProdProof score card for a sample app](assets/score.png)

## What it blocks

| Mistake | Example |
|---|---|
| Secret keys in code | OpenAI, Anthropic, Stripe, Supabase, AWS, GitHub, Gemini, Razorpay, database URLs and more |
| Secrets sent to the browser | `NEXT_PUBLIC_OPENAI_API_KEY`, `VITE_STRIPE_SECRET`, `dangerouslyAllowBrowser: true` |
| Supabase admin key in browser code | `SUPABASE_SERVICE_ROLE_KEY` in a client component |
| Open Supabase tables | `create table` without Row Level Security, or a policy that lets anyone change data. Also checks SQL sent through the Supabase MCP server |
| Open Firebase rules | `allow read, write: if true`, and time-limited test mode |
| Unsafe SQL and passwords | User input pasted into a query, passwords hashed with MD5 or SHA |
| Secrets in git | `.env` or a key in `git add`, `git commit` or `git push`, including keys in older commits that were never pushed |
| Keys typed into commands | Claude Code can save approved commands in `.claude/settings.local.json`, which people then commit |

Keys that are meant to be public are left alone: Supabase anon and publishable keys, Stripe `pk_` keys, Razorpay key IDs and Firebase web config.

## The 32 checks

**Fast:** caching, search debounce, lazy images, WebP, pagination, no N+1 queries, Brotli.
**Smooth:** skeletons, optimistic likes, no layout shift, responsive layout, empty states, page transitions.
**Secure:** Argon2id, keys on the server, roles, no SQL injection, rate limits, safe cookies.
**Scale:** more copies, queues, stateless servers, health checks, circuit breakers, idempotency keys.
**Reliable:** backups, structured logs, OpenTelemetry, timeouts, integration tests, rollback, P95.

Checks your app does not need are left out of the score. The scan looks for signs in the code, so `/prodproof:check` has Claude read the code before it reports.

## Privacy

Everything runs on your computer. ProdProof makes no network requests, collects no data and has no dependencies. It runs one script, `scripts/guard.mjs`, before Claude writes files or runs commands. That script reads the step, the file being changed, your `package.json`, your Supabase migrations and, for git commands, the changes about to be recorded. It can only refuse a step. It never approves one, and it never changes your files.

It keeps one small local log, in Claude Code's own plugin data folder, of when something was blocked and which rule did it, so the score card can show a count. File names and keys are never written to it, and keys are never printed.

## False alarms

Create `.prodproof.json` in your project:

```json
{
  "ignore": [
    { "rule": "browser-ai-client", "path": "src/bring-your-own-key/*" }
  ]
}
```

Leave out `rule` to skip a path completely. ProdProof stops Claude from editing this file, so only you decide what is ignored.

## Limits

- It catches common mistakes. It is not a security audit, and a full score does not prove that an app is safe.
- It checks what Claude does, not what you type in your own editor or terminal. For that, add a git hook such as [gitleaks](https://github.com/gitleaks/gitleaks).
- It cannot see your live database. For Supabase, also open the Security Advisor in the dashboard.
- A key split into pieces, or a program that writes the file for Claude, can get past it.
- If a check crashes, the step is allowed and you see a warning. If Node.js is missing, nothing is checked.

If a key was already in git or on a live site, replace it at the provider. Deleting it from the code is not enough.

## Develop

```
node --test tests/guard.test.mjs tests/check.test.mjs
claude plugin validate . --strict
claude --plugin-dir .
```

Found a false alarm or a missed leak? Open an issue with a made-up key in the same format, never a real one.

## License

MIT. ProdProof is an independent project and is not made or endorsed by Anthropic, Supabase, Google or any other company named here.
