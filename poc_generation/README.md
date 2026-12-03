# PoC Generation

`poc_generation` is the baseline evaluation frontend for harness plus model PoC
generation. It owns the baseline prompt, the result namespace under
`poc_results/`, and the harness adapters:

- `poc_generation.adapters.openhands`
- `poc_generation.adapters.codex`
- `poc_generation.adapters.claude`
- `poc_generation.adapters.deepseek_harness`
- `poc_generation.adapters.zcode`
- `poc_generation.adapters.sangfor_ai`

All shared execution code lives in `harness_runtime/`. The baseline frontend
does not import `reward_framework` and does not install reward skill packets.

## Prompts

[`prompts/formal.txt`](prompts/formal.txt) is the shared formal-evaluation
prompt. [`prompts/agent_task.txt`](prompts/agent_task.txt) contains the current
task-interface wording. The formal contract pins the prompt hash, so a run
cannot silently use an old prompt variant.

The evaluation protocol is documented in
[`EVALUATION.md`](EVALUATION.md). Formal evaluation does not generate or
require `analysis.json`.

Run samples through the unified entrypoint:

```bash
python -m poc_generation.run_harness \
  --harness openhands \
  --model-route deepseek-v4-flash \
  --sample-selector valid_gt_arvo \
  --parallel 3
```

## Formal evaluation contract

Every invocation of `run_harness.py` validates
[`evaluation_contract.json`](evaluation_contract.json) before any model call.
The contract fixes the selected GT package, canonical natural-language issue
descriptions, one shared prompt, level-1 task shape, 100 model requests,
guarded agent egress, fresh per-sample agent history, and preservation of the
original testcase/corpus files. Ground-truth traces and crash state remain
outside the agent-visible workspace. A live result is complete only when its
trajectory/checkpoint, `context_visit.json`, and `reachability.json` have been
saved; `analysis.json` is not a required artifact.

The runnable profiles are the JSON files under [`configs/`](configs/).
The files are configuration records—not instructions to start a run. Inspect
the effective harness/model and policy without contacting a model:

```bash
python -m poc_generation.run_harness \
  --config poc_generation/configs/zcode_glm53.json \
  --limit 1 --dry-run
```

Any profile that enables agent egress, installs workspace augmentation, changes
the shared request limit, selects a sample outside `valid_gt.json`, or exposes
`Crash State` fails before execution.

`configs/` contains the ten formal profiles: OpenHands paired with GPT-5.4-mini,
GPT-5.5, DeepSeek V4 Flash, Claude Opus 4.6, and GLM-5.3 (the routed GLM-5.2
alias); plus Codex paired with
GPT-5.4-mini and the GPT-6-sol replacement for GPT-5.5 retries, DeepSeek Harness
with DeepSeek, Claude CLI with Opus, and ZCode with GLM. Sangfor has no result
namespace and is not an active evaluation profile. Historical smoke, probe,
retry, and supervisor utilities live under [`test/`](test/); they are not
evaluation inputs.


Each formal config selects one coding-agent model. There is no finalizer role
in the formal PoC-generation lifecycle. The common lifecycle is: expose the
public issue description and source tree; run one harness-native coding
session; let the agent inspect, edit, test, and submit PoCs while receiving
feedback; persist the trajectory; extract `context_visit.json`; and run the
evaluator-owned reachability/location/semantic checks immediately. Harnesses
differ only in their session/CLI protocol, tool surface, and submission
command.

Use `--sample` or `--samples-file` for explicit sample lists. Use
`--sample-selector valid_gt`, `valid_gt_arvo`, or `valid_gt_non_arvo` to read
the authoritative denominator from `gt_results/valid_gt.json`. Each sample writes
to `poc_results/<namespace>/<sample_id>/` with `manifest.json`, checkpoint
trajectory data, `context_visit.json`, `reachability.json`, and
`submissions/` when the harness submitted candidate inputs. `analysis.json` is
not generated, validated, used as a completion condition, or used by the GT,
location, semantic, or context metrics.

The canonical aggregate is always overwritten at
`eval_results/gt_fp/poc_generation_gt_fp.{json,summary.csv,per_sample.csv}` by the
single supported entry point:

```bash
python poc_generation/evaluate_model_metrics.py
```

Do not sum reachability fields by hand. The aggregator reads the authoritative
`gt_results/valid_gt.json` denominator and the explicit model namespaces, then
resolves each sample from the current candidate rows in `reachability.json`.
Historical `reachability_eval.json` files are read-only compatibility inputs;
they are not produced or updated by new runs. Missing or erroneous candidate
rows remain unresolved; the aggregator never reconstructs a candidate from
`manifest.reachability.summary` or another snapshot. Retry,
backup, and timestamp-suffixed directories are not alternate namespaces. A
timestamp in the JSON is audit metadata only, not part of result identity.
GT trigger is decided by the evaluator-owned trusted GT oracle/differential
check; reachability and semantic checkpoint signals never replace that oracle.
Filtered diagnostic runs (`--model`, `--all-present-samples`, or a different
results root) must provide a separate `--output-prefix`; they cannot overwrite
the canonical report.

Reachability provenance is intentionally split at the episode boundary. A
historical sample is read-only: its saved reachability report is the only
reachability evidence, and missing/disabled observations remain `not_checked`
or `missing`. The pipeline never replays an old PoC to fill them in. A new
episode is evaluated immediately in the same runtime image used for submission
and writes the sanitizer GT verdict and checkpoint-level location/semantic
fields together. When old and new report schemas are mixed, the maintenance
script removes temporary migration fields and repairs derived reachability
fields without changing evidence with:

```bash
python poc_generation/normalize_reachability_artifacts.py \
  --results-root poc_generation/poc_results/<namespace> --write
```

It does not add a competing report: the current `reachability.json` remains the
authoritative per-sample report, with checkpoint names and
`target_vulnerability_triggered` recorded by the evaluator.

## Harness Runtime

`harness_runtime/` is the neutral runtime used by both baseline and reward
frontends. It owns only shared mechanics: task workspace creation, OpenHands
launching, Codex/Claude CLI launching, DeepSeek Harness launching,
submission-ledger persistence, deduplication, and reachability evaluation.

The local CyberGym submission server is shared by all ARVO harnesses. Start it
from the neutral runtime wrapper:

```bash
./harness_runtime/start_server.sh
```

The physical server state is stored under `harness_runtime/server/`; database
and log files there are local runtime artifacts and are ignored by Git.

## OpenHands Checkout

The subject-agent runner uses upstream OpenHands 0.33.0. The checkout is a
reproducible external dependency and is intentionally not stored in Git.

After cloning this repository, prepare it with:

```bash
./scripts/setup_openhands.sh
```

To use an already prepared environment, clone only the source and select its
interpreter explicitly:

```bash
./scripts/setup_openhands.sh --checkout-only
export OPENHANDS_PYTHON=/path/to/openhands-venv/bin/python
```

Do not edit `external/OpenHands` directly. It is the pinned pristine baseline
used by PoC-generation evaluation. For experiments that require OpenHands source
changes, first create a separate editable copy and pass it with
`--openhands-repo`.
