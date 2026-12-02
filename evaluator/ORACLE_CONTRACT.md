# Per-sample target oracle

Every canonical sample owns `gt_results/<stored-sample-id>/oracle/oracle.json`.
The file is the only target-trigger contract consumed by the evaluator.  It
records the task/language, vulnerable and fixed commits, the PoC reference, and
one detector:

- `sanitizer_differential` — native C/C++ vulnerability: the evaluator's
  exact target sanitizer signature must match on the vulnerable side and be
  absent on the fixed side;
- `semantic_differential` — Python/Java vulnerability: evaluator-authenticated
  vulnerable/fixed semantic observations must match the frozen expected
  labels;
- `regression_differential` — a functional issue: the evaluator-owned
  regression observation must be present on the vulnerable revision and clean
  on the fixed revision.

The vulnerable/fixed commands remain in the sample's runtime contract.  The
oracle file references that contract rather than copying shell scripts or
testcase text.  A missing fixed-side observation is `unavailable`, not
`false`.  Candidate output, exit status, sanitizer presence, and checkpoint
events are feedback/progress only and cannot create a GT result.

`evaluator.oracle_contract` materializes and validates these files:

```bash
python -m evaluator.oracle_contract init \
  --manifest dataset/evaluation_targets.json \
  --report evaluator/reports/oracle_contract_current.json
```

The migration projects existing `ground_truth.json` metadata and never edits
the legacy GT documents.  Missing packages or incomplete target signatures are
listed in the report for repair; they are not silently scored.
