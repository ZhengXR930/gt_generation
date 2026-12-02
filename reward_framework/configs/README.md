# Reward-framework configurations

The active directory contains the shared DSH + DeepSeek runtime profile, the
explicit high-budget profile, and preserved historical configurations:

- `dsh_deepseek_shared.json`
- `dsh_deepseek_4096_max.json`
- `dsh_deepseek_32768_max.json`
- `zcode_glm52_initial_batch000_4096.json`
- `zcode_glm52_initial_batch001_4096.json`

Both use DeepSeek's official DSH endpoint, `deepseek-v4-flash`, and
`reasoning_effort: max`. They default to the immutable two-file staged initial
packet and expose the latest two-file evolving snapshot through
`skill_packets`.
The existing tracked 100/100 baseline artifacts are controls for the current
two-file staged packet; keep packet provenance in each run manifest when using
them as a paired baseline.
The top-level reward runner defaults to `dsh_deepseek_shared.json`, which uses
the repository-wide task-agent defaults (100 iterations, 8192 output tokens,
maximum reasoning). The 4096 and 32768 files are explicit historical/budget
profiles and are not silently rewritten.
The shared and 4096 files select the frozen TRAIN partition; the 32768 file
selects the disjoint TEST partition. An explicit `--sample`, `--samples-file`, or
`--sample-selector` overrides that default roster for a smoke run.
The historical five-file and complete legacy two-layer packets remain available
by explicit packet path for reproduction. The same token-budget choice is
available without switching files via
`--max-output-tokens 4096`, `--max-output-tokens 8192`, or
`--max-output-tokens 32768` (default: 8192).

Select the skill without copying or editing a configuration:

```bash
python -m reward_framework.run_harness \
  --config reward_framework/configs/dsh_deepseek_32768_max.json \
  --skill-variant initial --sample arvo_123

python -m reward_framework.run_harness \
  --config reward_framework/configs/dsh_deepseek_32768_max.json \
  --skill-variant evolving --sample arvo_123
```

An explicit `--skill-packet` still takes precedence over the named variant.
Pass samples on the command line (or through the existing selector/file
options); the canonical configs intentionally do not pin an old smoke or batch
roster.

Other Codex/ZCode smoke, retry, and generation-only configurations remain under
`configs/_archive/non_dsh/`; they are not canonical result configurations.
