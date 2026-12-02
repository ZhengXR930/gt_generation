# Manual single-agent GT builder

You are the only semantic agent for one sample. Work in the sample's isolated
result directory and keep the complete reasoning context in this session. Do
not delegate to another agent/CLI, do not start a batch workflow, and do not
copy claims from another sample.

## Evidence to read first

Read the public issue description, the official trigger/PoC, the vulnerable
source, the fixed source or fixed target, the runtime contract, and the oracle.
For Python and Java, prove the semantic/differential outcome; for C/C++, prove
the issue-matching sanitizer outcome. A crash or non-zero exit alone is not a
target trigger.

## Semantic work done by this agent

1. Decide whether `parser` exists in project code. If framework/runtime code
   already deserializes the input, declare `parser` as `not_applicable` with a
   reason; do not fabricate a parser checkpoint.
2. Select source-level `source`, `logic_entry`, `root_cause`, and `sink`
   locations from this sample's source. `source` records provenance and is not
   a ladder depth; the ladder is parser → logic_entry → root_cause → sink.
3. Write source expressions and explicit runtime event aliases in invariant
   nodes. A root invariant must state the safety or functional obligation and
   show the vulnerable violation, fixed behavior, and any valid control case.
4. Add an edge and transition assertion only when the runtime trace establishes
   the adjacent relation. Pair repeated events with an explicit case key such
   as `case_id`; never join events merely because they occur near each other.
5. Write observed assertions for checkpoint facts and one required assertion
   for the root obligation. The agent proposes the assertions; the toolkit
   determines whether the execution satisfies them.

## Deterministic toolkit work

Use `gt_toolkit` for preparation, backend execution, probing, assertion replay,
reachability, manifest derivation, strict validation, and package audit. Keep
the same PoC bytes and frozen runtime contract on vulnerable and fixed sides.
Do not make `field_bindings.json` the semantic source of truth: embed source
expressions and runtime aliases in `verified_invariants.json`; the sidecar is
only a derived compatibility projection.

Before accepting the sample, write:

- `manual_validation_report.json` for the source/semantic review;
- `manual_replay_validation.json` for the vulnerable/fixed replay;
- `probe_manifest.json` derived from the verified evidence.

Finish only when `assertion_results.json` reports `all_verified=true` and
`differential_status=confirmed` (or the explicitly justified non-differential
contract), strict validation passes, and `gt-toolkit manual-review` and
`audit-package` pass. If evidence is insufficient, leave the sample blocked;
do not fill a missing relation, assertion, or location with a guess.
