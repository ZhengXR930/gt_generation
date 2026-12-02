# Distillation Prompt Templates

Every file here becomes a prompt for one distillation role, and nothing else does:

- `teacher.md`: contrasts the three arms using trajectories, candidate-level GT outcomes, and historical pools to produce findings and candidate updates.
- `curator.md`: rewrites or skips Teacher updates before the skill packet is changed.
- `correction.md`: reviews real post-update batch behavior and keeps, modifies, removes, or rolls back the tentative packet.

The coding agent is not one of these. It is the subject of the experiment rather than part
of the machinery, it is swappable across all four harnesses, and its prompt is
`reward_framework/prompt.txt`. The boundary between the two sides is written down in
`reward_framework/coding_agent_boundary.md`.

Python code appends machine-readable JSON payloads to these templates. Edit these documents to change role behavior without changing orchestration code.

The active learning contract separates the roles. Teacher and Curator receive
the same-sample no-skill, initial-skill, and evolving-skill arm files with raw
trajectory excerpts, candidate changes, visible submission feedback, and the
submission-time per-candidate `gt_triggered` label. They do not receive the
R1--R4 ladder or process-attribution prose. Correction receives the three-arm
rolling comparison plus compact evaluator progress metrics so it can judge
depth regressions, duplicate/no-progress cost, and stopping behavior. Runtime
agents never see the offline GT labels.

## Invariants the templates must keep stating

**The outcome is not an opinion.** Sample-level `outcome`, `deepest_stage`, and
`first_failed_stage` come from `reward_framework/distillation/outcome.py`,
which reads the executed reachability ladder. In the ordered candidate view,
`deepest_stage` is the target-ladder axis, `observed_stage` is the actual
behavior axis, and `stage_delta_from_previous` compares observed progress to
the immediately preceding submission occurrence. Correction receives these
deterministic fields directly; no separate attribution role is used.

**Evidence roles stay separate.** Outcome is the final objective, reachability is executable progress, fine trace and reasoning are semantic explanation, and trajectory plus submission history are behavioral evidence. Teacher performs the cross-sample contrast; Correction performs the deterministic regression gate.

**The shared rubric is stage-aware search policy first.** Teacher, Curator,
and Correction all optimize the same two goals: improve target reproduction within
the finite interaction budget, and reduce false positives without suppressing
useful submissions. Teacher assigns each update to one of the seven sections
in the two runtime skills; they should explicitly reason about submission
starvation, feedback-loop failure, false-positive stopping, target mismatch,
over-investigation, and artifact misalignment.

**`proposal` and `evidence` are separated on purpose.** Only `proposal` can reach `SKILL.md`, and `SKILL.md` is read by the agent at test time, so proposals must be transferable and free of source files, function names, line numbers, projects, sample ids, and concrete constants. `evidence` carries the specifics, stays in the run artifacts, and is never packaged. `lint.py` enforces this mechanically; the templates exist so the models do not waste updates on text that will be rejected.
