# Distillation implementation

This package contains the harness/model-configurable implementation of the
frozen three-role learning loop (Teacher, Curator, and Correction; the coding
agent is the data-producing arm):

- `outcome.py`, `progress.py`: normalize evaluator evidence and build the
  deterministic compact-progress view used by Correction;
- `roles.py`, `prompts.py`: execute the role sessions using the four reviewed
  templates under `prompt_templates/`;
- `teacher_evidence.py`, `pools.py`: build the three-arm Teacher/Curator view
  (trajectory, candidate-level GT, and historical pools) and the compact
  progress view used by Correction;
- `skill_packet.py`: validate, materialize, and update the two runtime skills;
- `cli.py`: the sole batch orchestration entry point;
- `audit.py`, `lint.py`, `reference.py`, `artifacts.py`, `splits.py`: validation,
  artifact access, and frozen split support.

The role templates are intentionally separate from the coding-agent task prompt
(`reward_framework/prompt.txt`). There is no second distillation script or
alternate coding-agent prompt in this directory. Historical/final
role-template copies are not loaded by `prompts.py` and are not active inputs.
The role runner can execute through DSH, Codex, or ZCode; the active learning
run is selected by its run configuration.

The frozen production mode is `full`: Teacher and Curator see the same-sample
no-skill, initial-skill, and evolving-skill trajectories with submission-time
`gt_triggered` labels; Correction additionally receives the paired rolling
comparison and compact evaluator progress metrics. No standalone attribution
role is run, and evaluator labels are never exposed to the coding agent.

The only planned ablation modes are:

- `w/o_paired_evidence`: all three roles see only the evolving arm;
- `w/o_curator`: Teacher proposals pass directly through Apply, retaining the
  structural validator and the 21-lesson cap;
- `w/o_correction`: Teacher and Curator run normally, but no regression gate
  or Correction update is applied.

Historical role artifacts are archived and are not active inputs.

The active packet contract is exactly the two-file staged layout under
`reward_framework/skill_packets/`: four reproduction stages and three
submission stages, with at most three lessons per stage. The updater rejects
five-file packets, action-stage packets, modular lesson directories, and old
role artifacts instead of interpreting them through a compatibility path.

Use the same batch entry point for a controlled run, changing only the mode:

```text
python -m reward_framework.distillation.cli train-batches \
  --run-dir <run> --start-batch 0 --end-batch 4 --ablation-mode w/o_paired_evidence
```

The other values are `w/o_curator` and `w/o_correction`; omitting the option
or passing `full` selects the production path.  Each batch records the mode in
`training_loop.json`.  The three ablations share the normal packet validator,
lesson lint, per-stage capacities, and artifact schema, so their results stay
separate by `--run-dir` and cannot rewrite a full-mode run.
