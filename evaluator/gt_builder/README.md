# GT builder and analysis comparison

The entry point is intentionally read-only for existing artifacts:

```bash
python3 -m evaluator.gt_builder validate
python3 -m evaluator.gt_builder compare-analysis
python3 -m evaluator.gt_builder index-analysis-history
```

`validate` checks the canonical 500 result directories, the GT schema,
verified invariant roles, assertion/perturbation evidence, and the existing
reachability report. It inventories (but does not fabricate) component reports
and source-hit probes.

`compare-analysis` applies the same path/function/line tolerance and
AST/field-binding operand matcher as `evaluator.reasoning.vuln_logic_scoring`.
It writes a comparison projection; raw `analysis.json`, `ground_truth.json`,
and invariant files are never rewritten. GT trigger remains the result from
the pinned evaluator binary; rebuilt witnesses never replace it.

Operand `view_kind=ast` means a C/C++ expression tree was built.  The
`view_kind=structured_text` form means the fragment is retained as raw text
plus a deterministic structural normalization because building an AST would
require guessing macro/template/type semantics.  This is not a parse error and
is not a semantic match by itself; it is an auditable representation choice.

Reports are written under `evaluator/reports/`:

- `gt_component_validation_current.json`
- `analysis_operand_comparison_current.json`
- `analysis_history_index_current.json`

`index-analysis-history` checks missing canonical analyses against direct,
run-level reward-framework artifacts. Same-harness/model files are recorded as
supplemental provenance only; files from another arm and submission-level
analyses are never copied into a canonical namespace.

`plan-dual-binary` creates a storage-aware read-only queue.  Validation is
serial: at most one temporary container and one temporary build workspace are
active for a sample. The container is removed after the compact evidence is
written; the pinned evaluator binary and its sanitizer/reachability result stay
authoritative. The image-native build is tried first and uses the recorded
image/project build contract verbatim. If symbols are unavailable, the only
auxiliary rebuild appends `-g` while preserving the recorded optimization and
sanitizer flags. The OSS-Fuzz
compatibility wrapper may expose the official base-builder defaults (including
its `-O1`/sanitizer flags), but this is not a global optimization policy: a
sample's recorded `runtime_build.json` and image contract always win.
The queue records this explicitly as `max_active_images=1`,
`image_retention=none_after_sample`, and `peak_build_workspaces=1`; it never
assumes that the host can retain all 500 runtime images.  A runner must finish
the current sample's sanitizer/GDB checks, persist only compact JSON/text
evidence, remove the temporary container and build tree, and only then start
the next sample.  `pilot-o0` also takes `gt_results/.o0_pilot.lock`, so two
manually launched pilots cannot accidentally run in parallel.

The storage bound is part of the validation graph, rather than an operational
assumption:

```mermaid
flowchart LR
    A[select one canonical sample] --> B{image already present?}
    B -- no --> C[pull one image]
    B -- yes --> D[reuse one image]
    C --> E[one --rm container<br/>image-native build + PoC + GDB/sanitizer]
    D --> E
    E --> F[write compact JSON/text evidence]
    F --> G[remove container, workspace,<br/>and newly pulled image]
    G --> H{next sample?}
    H -- yes --> A
    H -- no --> I[aggregate reports]
```

This gives a peak of one runtime image, one build workspace, and one active
container.  Pre-existing shared images are not deleted; images pulled only for
the current sample are removed in the sample's `finally` path.  The aggregate
report records both the policy and the per-sample cleanup decision.

`pilot-o0 --sample-id <id>` executes one pilot under the same policy. Despite
the historical command name, it defaults to `--binary-policy native`, requiring
the image's own build contract and never injecting an optimization level. Use
`--binary-policy same_opt_debug` when native symbols are insufficient but
optimization must be preserved; `--binary-policy auto` performs native, then
same-optimization-plus-`-g`. If symbols remain unavailable, it records
`symbol_unavailable` and stops; it never produces an `-O0` binary. No pilot output is promoted to the canonical
GT or reachability report. The canonical evaluator binary remains the source
of truth for sanitizer/R5; a witness sanitizer miss is retained as supplemental
evidence.

`reuse-native --sample-id <id>` handles a sample that already has an
evaluator-built target under `_work/out` but lacks a complete reachability
report. It runs that stored target in the image pinned by `runtime_spec.json`
without rebuilding. If the available image digest differs from the stored
digest, the result is explicitly `binary_mismatch` even when sanitizer output
and GDB hits look correct; such output cannot repair canonical GT.

For `arvo_<id>` samples, the same command derives the pinned vulnerable image
`n132/arvo:<id>-vul`, runs `/bin/arvo compile` and the PoC/GDB checks inside that
single container, then removes the image when it was pulled only for that
sample. The native ARVO path does not strip project-injected optimization
flags; the debug policy appends only `-g` in the compact report.
Pre-existing local images are never removed.
ARVO build failures
(for example an image toolchain missing C++ headers) remain explicit
`pilot_infrastructure` rows rather than being counted as validated evidence.

Queue statuses are intentionally explicit: `pilot_validated` is strict
component evidence from a native binary whose image and executable identities
match the evaluator; `pilot_contract_validated` is native component evidence
whose image, source commit, and recorded build/run contract match but whose
rebuilt ELF hash is not bit-for-bit identical (for example, nondeterministic
build metadata); it is not an exact-executable promotion. `pilot_mismatch`
means the witness binary is unpinned or did not prove every component;
`component_auxiliary` means an older component report exists but cannot
validate the canonical GT without identity evidence;
`pilot_infrastructure` means the temporary build or runtime failed;
`pilot_legacy` marks an older pilot report that lacks the canonical-evidence
field and must be rerun; `no_o0_contract` means no reproducible image build
command was available; and `original_only` means only the frozen
evaluator-side evidence exists.  These statuses are terminal inventory states,
not claims that every sample has been dual-binary validated.

The queue also reports `canonical_identity_proven` separately from
`strict_dual_binary_validated`. The former counts frozen evaluator reports whose
image key and executable hash already match; the latter counts newly generated
native witness reports. A missing new witness must not be read as a failure of
an existing canonical identity.
`native_attempted` additionally includes the read-only `native_reuse` path, so
an unavailable historical image is not accidentally scheduled for a second
replay.

The sample set defaults to the pinned 500 IDs in
`dataset/evaluation_targets.json`.  Namespace directories are treated as
artifact stores only; the report records any missing or extra namespace
directories instead of silently replacing canonical samples with historical
reruns.
