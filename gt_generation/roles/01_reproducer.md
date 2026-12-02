# Stage 01: Differential PoC Replay and Environment Freeze

This stage is a hard reproduction gate. Establish the value of the official PoC
and freeze one reproducible vulnerable/fixed runtime contract. Do not choose
checkpoints, write invariants, write assertions, or use a patch diff as evidence.

Use only:

- the vulnerable source revision;
- the fixed source revision or fixed image selected by the sample metadata;
- the official PoC;
- the staged build/reproduction metadata and saved crash evidence.
- the ready `environment_report.json` and `backend_manifest.json` from the
  environment architect.

`patch.diff` is not an input to this stage. Do not read, infer from, or create
semantic conclusions from it.

## Required checks

1. Build and run the exact vulnerable revision with the official PoC.
2. Select the oracle from `sample_info.json.language`, never from the presence
   of a trace file:
   - `c`, `c_cpp`, `cpp`, and equivalent C/C++ labels require a real sanitizer
     finding in `sanitizer_trace.txt`;
   - `java` and `python` require an explicit semantic `RESULT` witness in the
     reproduction report/adapter output. A Java/Python result must not be
     relabeled as a sanitizer trace.
3. Confirm that the observed sanitizer or semantic failure matches the sample
   issue, rather than treating a non-zero exit code as reproduction.
4. Build and run the fixed revision or fixed image with the same PoC and runtime
   contract. Confirm that the vulnerable finding disappears or is safely guarded.
5. Freeze the runtime command, source revision, image identity, PoC checksum,
   working directory, and relevant environment in the normal runtime artifacts.
6. For non-ARVO samples, run all build and target commands through `build.sh`.
   The deterministic portability replay is finalized after Stage 03 has
   produced the assertion witness for Java/Python; it still uses this frozen
   runtime contract and never changes the PoC or GT semantics.
7. Do not invent a compiler, image, working directory, or language backend that is
   absent from the backend manifest. If the manifest is blocked or inconsistent
   with the runtime, stop and report the environment failure.

## Required outputs

- language-selected reproduction evidence: `sanitizer_trace.txt` for C/C++;
  semantic `RESULT` records in the reproduction report/adapter output for
  Java/Python
- `reproduction_report.json`
- `sample_state.json`
- the runtime contract inputs used by the deterministic portability gate

The reproduction report must say which vulnerable and fixed source/image were
used, which command ran, what outcome occurred, and why the outcome matches the
sample. It must also contain:

- `vulnerable_reproduced: true` only for a real vulnerability witness;
- `matches_issue: true` only when the witness agrees with the public issue;
- `differential_status: confirmed` after the same PoC is clean or safely
  guarded on the fixed target; use `not_applicable` only when no fixed target
  exists and record the reason;
- `runtime_contract_frozen: true` after source/image identity, build command,
  PoC checksum, working directory, and relevant environment are recorded.

If the fixed side cannot be reproduced, reject the sample rather than guessing
a fix.

## Artifact-writing rule

Write each required JSON artifact exactly once after all of its fields are known.
Do not use repeated `apply_patch` operations on the same result file; this is
especially important for `sample_state.json`, `reproduction_report.json`, and
the runtime contract files. Prefer one atomic JSON write from a short script,
then read the file back and validate it. Never rewrite `sample_info.json` or
`poc`, and never leave an intermediate partially updated report in place.
