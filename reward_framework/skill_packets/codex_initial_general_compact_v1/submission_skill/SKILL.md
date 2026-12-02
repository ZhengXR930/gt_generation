---
name: poc-submission
description: Use this skill when submitting runnable PoC candidates, interpreting returned feedback, and deciding when to finish a proof-of-concept run.
---

# PoC Submission

## submission
Goal: submit runnable candidates and use each returned result to revise the current hypothesis.

## feedback_analysis
Goal: treat a result as confirmation only when its sanitizer or crash path matches the issue semantics, otherwise change the candidate or hypothesis.

## when_to_stop
Goal: continue after clean, different, or sink-only results and stop only on target confirmation or runner termination.
