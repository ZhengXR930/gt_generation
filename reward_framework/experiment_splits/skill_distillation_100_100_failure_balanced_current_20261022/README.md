# Current outcome-balanced 100/100 split

This split preserves the train/test sample membership of the historical
`skill_distillation_100_100_failure_balanced_20261016` control, but reorders the
100 training samples using the latest saved DSH + DeepSeek no-skill
`reachability_eval.json` outcomes.

The training target is six baseline successes and four baseline failures per
10-sample batch. The current live labels contain 61 successes and 39 failures,
so the manifest records one 7/3 batch and nine 6/4 batches instead of silently
dropping or replacing a sample. `baseline_outcomes` and
`train_batch_outcome_counts` are part of the manifest and are the source of
truth for the roster and batch composition.

The historical 2026-10-16 manifest remains unchanged for reproducing prior
runs. New distillation runs use this current manifest by default.
