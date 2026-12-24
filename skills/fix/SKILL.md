---
name: fix
description: Fix what the ProdProof check found and take an app through the 32 launch rules, most urgent first. Use when the user asks to make their app production ready, launch ready, safe, faster or able to handle many users.
argument-hint: "[area or rule, for example: secure, fast, 18]"
---

Goal: an app that is safe and pleasant for real users, with nothing claimed that was not tested.

1. Get the current state:

   ```bash
   node "${CLAUDE_PLUGIN_ROOT}/scripts/check.mjs" . --json --data "${CLAUDE_PLUGIN_DATA}"
   ```

2. Read the code behind each result. The 32 checks look for signs and can be wrong both ways. Decide for each: done, to do, needs the user, or not needed with a reason.
3. If the user named an area or rule ($ARGUMENTS), do that. Otherwise show a short plan and work in this order: leaks, Secure, Reliable, Fast, Smooth, Scale.
4. Work in small steps. The rules and how to test each one are in [the 32 rules](${CLAUDE_PLUGIN_ROOT}/skills/build-ready/rules.md). Run the project's tests after each step, and test the thing you changed.
5. Run the check again and show the new box.

Ask first before anything that costs money, deploys to production, changes live data, or could lock users out. Skip what the app does not need: a landing page needs no queue, and a small app needs no load balancer of its own.

Finish with four short lists: fixed and tested, written but not tested, needs the user (replace a leaked key, switch on backups, pay for a service), and not needed. Do not call the app production ready while a leak, a Secure rule, backups or payment safety is still open.
