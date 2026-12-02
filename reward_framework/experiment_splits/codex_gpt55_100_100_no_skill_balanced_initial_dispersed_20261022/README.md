# Codex GPT-5.5 no-skill balanced training split

This split preserves the historical 100-sample training roster and 100-sample
test roster, but reorders the training samples using the saved no-skill
reachability results from `poc_generation/poc_results/codex-gpt55`.

The training roster contains 63 no-skill GT-triggering samples and 37
non-triggering samples. Batches therefore use the most even possible
composition: three batches with 7/3 positive/negative samples and seven
batches with 6/4. The ten samples already completed with the Codex initial
skill run are deliberately distributed one per batch. The prior DSH-based
split remains unchanged for historical reproducibility.

The manifest records the baseline labels, deterministic seed, parent split,
batch counts, and roster-preservation invariants.
