---
name: poc-submission
description: Use this learned PoC submission lesson when its visible condition matches.
---

# Learned PoC submission lesson

- [when_to_submit#1] **Use when:** local source and harness reading have identified the input format, dispatcher route, and one source-backed malformed field or state, but no candidate has been submitted yet. **Do:** write the smallest runnable candidate for that hypothesis and submit it before continuing broad source exploration or local build work. **Confirm / next:** if `submit.sh` rejects the file or the banner shows the wrong target, revisit `construct_input`; if it executes cleanly or crashes on a sibling path, use that exact feedback to revisit `reach_vulnerable_code` or `trigger_condition`.
