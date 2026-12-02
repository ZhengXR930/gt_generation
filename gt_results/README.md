# Canonical GT layout

Each active sample is a directory containing `ground_truth.json` and exactly
one authoritative target oracle at `oracle/oracle.json`.  The evaluator uses
the oracle, not a legacy `target_triggered` field or a replay summary.

Oracle detector kinds are fixed by task:

- `sanitizer_differential`: C/C++ vulnerability; the target sanitizer
  signature must occur on the vulnerable revision and be absent on the fixed
  revision.
- `semantic_differential`: Python/Java vulnerability; the benchmark-specific
  semantic observation must differ between the vulnerable and fixed revisions.
- `regression_differential`: functional issue; the official regression test
  must fail/observe the issue on the vulnerable revision and pass on the fixed
  revision.

An ordinary crash, non-zero exit, or checkpoint hit is not a target oracle.
Incomplete evidence is kept under `pending_gt/` and is never scored as false.
Use `evaluator.oracle_contract` and the capped-roster audit to validate the
active set.
