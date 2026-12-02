# GT Contract Schemas

These schemas describe the target GT contract for migrated artifacts. They are
intentionally focused on deterministic comparison fields instead of generation
metadata:

- No artifact-level `schema_version` is required.
- `type` is optional. It may preserve an old free-text subtype, but it is not a
  generation requirement and should not be used for scoring.
- Source expressions are carried by `operands`.
- Semantic comparison is carried by `relation`.
- The relation operator set is closed: `lt/le/eq/ne/gt/ge`,
  `in/not_in/within/not_within`, `unsafe_call/unsafe_pattern`, `guarded_by`,
  `matches/not_matches`, and the unary
  observation/state operators `calls/returns/raises/freed/uninitialized/alive`.
  Binary operators require two source expressions; unary operators use
  `right: null`.
- `ground_truth.json` uses one canonical `logic_entry` anchor for the
  vulnerability-specific ladder endpoint. `source` is the traditional taint
  source and is auxiliary to the ladder; root cause and sink remain separate
  anchors. All anchors carry explicit source operands; source and logic entry
  have no safety relation, while root cause and sink require a `relation` key
  whose value may be `null`.
- Duties that do not have a reducible source predicate use `relation: null`.
  Their source operands, locations, verified assertions, and invariant order
  remain the evidence; no semantic operator or invented instrumentation field
  is added merely to make the obligation look binary.
- `verified_invariants.json` nodes and edges both require `relation`, making the
  invariant graph directly comparable with subject `vuln_logic` claims.
- Runtime/source binding metadata is embedded in invariant operands as optional
  `event`, `field`, and `aliases` properties. `field_bindings.json` is only a
  derived compatibility projection; evaluators must derive it from the
  invariant first and may use the sidecar only as a legacy fallback.

Suggested migration order:

1. Upgrade `ground_truth.json` anchors with `operands` and root/sink relations.
2. Materialize `root_cause_criterion` as a `root_cause` node in
   `verified_invariants.json`.
3. Normalize invariant node/edge operands and relations.
4. Validate assertion foreign keys against real invariant node/edge ids.
