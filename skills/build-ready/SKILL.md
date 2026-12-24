---
name: build-ready
description: Rules for building web apps, APIs and backends that are ready for real users. Use when creating or changing an app, page, API route, login, database table, payment, upload, search or deployment, even if the user does not mention production.
---

Build the parts you touch to launch standard from the start, so the user does not have to ask.

- Reuse the project's own stack and patterns. Do not add a dependency only to tick a rule.
- Apply only the rules that fit the task. For a small change, do not rewrite unrelated code; mention other gaps in one line.
- Test what you build. If you could not test something, say so.
- Ask before anything that costs money, deploys, changes live data or could lock users out.

## Never do these (ProdProof blocks them)

- Put a secret key in code, in an example file or in a command. Keep it in `.env` and read it on the server.
- Give a secret a public prefix such as `NEXT_PUBLIC_` or `VITE_`. Those are copied into the browser.
- Call an AI or payment provider from the browser with your own key. Use a server route.
- Create a Supabase table without Row Level Security and policies, or open Firebase rules to everyone.
- Paste user input into SQL, or hash passwords with MD5 or SHA.
- Commit `.env`.

If ProdProof blocks a step, do it the safe way and tell the user in one plain sentence what was stopped. Do not work around the block. If it is a false alarm, show the user the entry they can add to `.prodproof.json` themselves.

## The 32 rules

Read [rules.md](rules.md) for details and tests when a rule applies.

| Building | Rules |
|---|---|
| Any page | 3 lazy images, 4 WebP, 10 no layout shift, 11 fits every screen, 13 smooth transitions |
| Lists and search | 2 debounce, 5 pagination, 6 no queries in loops, 8 skeletons, 9 instant likes, 12 empty states |
| API or backend | 1 caching, 7 Brotli, 15 keys on the server, 17 safe SQL, 18 rate limits, 22 stateless, 27 logs, 29 timeouts |
| Login and roles | 14 Argon2id, 16 roles on the server, 19 safe cookies |
| Payments | 25 idempotency keys |
| Email, images, reports, outside services | 21 queue, 24 circuit breaker, 29 timeouts |
| Launch and hosting | 20 more copies, 23 health check, 26 backups, 28 tracing, 30 integration tests, 31 rollback, 32 P95 |
