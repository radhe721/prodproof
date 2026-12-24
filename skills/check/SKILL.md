---
name: check
description: Scan the current project for leaked keys, open databases and unsafe code, and score it on 32 launch checks. Use when the user asks if their app is safe, ready to launch or production ready, or asks for their ProdProof score.
argument-hint: "[folder]"
---

Run this from the project folder. If the user named a folder ($ARGUMENTS), put it in quotes in place of the dot.

```bash
node "${CLAUDE_PLUGIN_ROOT}/scripts/check.mjs" . --data "${CLAUDE_PLUGIN_DATA}"
```

Then answer in the user's language, in plain words. Assume they may not be a developer.

1. Show the box exactly as printed, in a code block. It holds no file names or keys, so it is safe to screenshot. The list below it is private.
2. Explain the leaks first, worst first: what could happen, and what fixes it.
3. The 32 launch checks only look for signs in the code. Before you repeat a result, open the file it names. Correct any that are wrong, and say so. Items marked `?` can only be answered by the user or their hosting dashboard.
4. End with the three fixes that matter most, and offer to do them with `/prodproof:fix`.

If a real key was in git, in the built website or in a command, tell the user to replace it at the provider. Removing it from the code does not make it safe again. Never print a key, not even part of one.

The scan reads files on this computer. It cannot see live database settings, so for Supabase also point the user to the Security Advisor in their dashboard. A high score means nothing was found, not that the app is proven safe.
