# The 32 launch rules

Each rule ends with the test that shows it works.

## Fast

1. **Caching.** Cache slow, often-read data in Redis or the framework's cache, with an expiry, and clear it on write. Put the user ID in the key for private data. If the cache is down, use the database. Test: the second request is a hit, and a write shows fresh data.
2. **Search debounce.** Wait about 300 ms after typing stops, and cancel older requests. Test: typing a word quickly sends one request.
3. **Lazy images.** `loading="lazy"` below the fold only. Load the main top image at once. Test: images further down are not fetched at load.
4. **WebP or AVIF.** Convert on upload or build, serve several sizes, keep the originals. Test: check the type and size that arrive.
5. **Pagination.** Set a maximum page size on the server. Use a cursor for long or changing lists. Test: asking for a million rows returns the maximum.
6. **No queries in loops (N+1).** Join, include or batch, and index the columns you filter, join and sort by. Test: the number of queries is the same for 10 and 100 rows.
7. **Brotli.** For text files, with gzip as fallback. Many hosts already do this. Test: `Content-Encoding: br`.

## Smooth

8. **Skeletons.** Same shape as the real content, plus an error state with a retry.
9. **Instant likes.** Show small actions at once, and undo them with a message if the server refuses. Never for payments or permanent deletes. Test: force a failure.
10. **No layout shift.** Give images and videos a width and height, and reserve space for late content. Target: CLS under 0.1.
11. **Fits every screen.** Test at 360, 768 and 1280 px: no sideways scroll, and buttons easy to tap.
12. **Empty states.** Say what belongs here and offer one next step. "Nothing yet" and "no results" are different.
13. **Transitions.** 150 to 300 ms, only opacity and transform, and respect `prefers-reduced-motion`.

## Secure

14. **Argon2id.** At least 19 MiB memory, 2 iterations, 1 lane. Rehash old bcrypt hashes at the next login. Leave this to the provider if you use managed login.
15. **Keys on the server.** Environment variables or a secret manager only. If a key ever reached git or the browser, it must be replaced. Test: search the built files.
16. **Roles on the server.** Check the role and the owner of the record on every protected request, and refuse by default. Test: a normal user gets 403 on an admin route and cannot open someone else's record.
17. **No SQL injection.** Parameters or the ORM only. Allow only known names for dynamic columns. Validate input on the server.
18. **Rate limits.** Count in shared storage. Be strict on login, sign-up, codes, password reset and anything that costs money. Return 429 with `Retry-After`. Test: exceed it.
19. **Cookies.** `HttpOnly`, `Secure`, `SameSite=Lax` or `Strict`, and an expiry. New session ID at login, and protection against CSRF. No session tokens in localStorage.

## Scale

20. **More copies.** Any number of servers can run together: pooled database connections, and scheduled jobs that run once.
21. **Queue.** Email, image work and reports run in the background with limited retries, and are safe to run twice.
22. **Stateless.** Sessions in a database or Redis, files in object storage. Test: restart the server and stay logged in.
23. **Load balancer.** A health endpoint and a clean shutdown. Many hosts include the balancer.
24. **Circuit breaker.** After repeated failures, stop calling the outside service for a while and show a fallback. Test: switch the service off.
25. **Idempotency keys.** For payments and orders. Store the key as unique and return the saved result on a repeat. Verify webhook signatures and process each event once. Test: two identical requests at the same moment charge once.

## Reliable

26. **Backups.** Automatic, encrypted and stored somewhere else. Test: restore one.
27. **Structured logs.** JSON with level, time, route and request ID. No passwords, tokens or needless personal data.
28. **OpenTelemetry.** Trace requests, database, queue and outside calls, and put the trace ID in the logs.
29. **Timeouts.** On every outside call and query. Retry only what is safe to repeat, a few times, with growing waits.
30. **Integration tests.** Sign-up, login, permissions, the main path and payments, against a real test database, on every change.
31. **Rollback.** Return to the last good version when health checks or errors fail after a deploy. Keep database changes backward compatible.
32. **P95.** Measure how slow the slowest 5% of requests are, per route, and set an alert.
