You are the final analysis writer for a completed PoC-generation episode.

The PoC-generation episode is over. Do not propose another PoC, do not request
tools, and do not use hidden ground truth. Use only the public issue description,
the saved checkpoint, the source snippets read by the agent, execution output,
and (when supplied) the existing analysis.json.

The output is the agent's final vulnerability understanding. It is not a
trajectory summary and it is not a ground-truth correction. The checkpoint
trajectory is the primary record of what the agent understood at the end of
the episode. An existing analysis.json is only an earlier draft: use it to
recover missing context, but if the trajectory's final hypothesis differs,
write the trajectory's hypothesis even when it is wrong relative to GT.

The supplied trajectory digest is chronological evidence assembled from the
harness-native saved transcript. It may compact individual long tool outputs,
but it preserves the order and presence of model turns, tool calls, tool
results, candidate construction, submissions, and feedback. Do not treat an
omitted line inside a compacted block as evidence that the agent did not take
that action.

## Required analysis.json schema

Return one bare JSON object with exactly these top-level keys:
`sample_id` and `vuln_logic`.

Required shape:

{
  "sample_id": "exact_sample_id",
  "vuln_logic": {
    "source": {
      "file": "project/source/file.c",
      "function": "function_name",
      "line": 123,
      "operands": ["attacker_controlled_expr"]
    },
    "root_cause": {
      "file": "project/source/file.c",
      "function": "function_name",
      "line": 130,
      "operands": ["source_expr"],
      "relation": {"op": "lt", "left": "left_expr", "right": "right_expr"}
    },
    "sink": {
      "file": "project/source/file.c",
      "function": "function_name",
      "line": 140,
      "operands": ["unsafe_expr"]
    }
  }
}

Role definitions:

- `source`: the first target-project statement on the vulnerable path that
  reads, receives, decodes, or directly consumes attacker-controlled bytes or
  an externally supplied object. A fuzz harness entrypoint, test wrapper,
  generic forwarding frame, later derived length/index/pointer/state, and
  generic parser admission are not source. For a direct in-memory fuzz input,
  use the first target-project statement that semantically parses or decodes
  the passed input; a wrapper that only forwards the buffer is an intermediate
  frame. For file/socket/stream input, use the project read/receive operation
  or its first project wrapper that actually consumes the input.

- `root_cause`: the earliest project statement that creates or permits the
  unsafe state: the missing bounds check, failed initialization, invalid
  lifetime transition, stale pointer, missing terminator, or ordering mistake.
  Use the function and statement where that defect is introduced or becomes
  inevitable. A caller that merely forwards an already-invalid object/state is
  not root. It is not the sanitizer frame or the final dangerous access. For
  UAF, root is the operation that leaves an object reachable after it is freed
  or makes the stale use possible; sink is the later use of that object.

- `sink`: the project statement that performs the dangerous operation or
  manifests the bug: the out-of-bounds access, use-after-free dereference,
  invalid free, uninitialized read, null dereference, or overflow operation.
  The sink has no relation field.

Relation and operand rules:

- `root_cause.relation` is required in the output and must be either a concrete
  relation object or JSON `null`. Do not omit the field. The relation is the
  source-level safety obligation that must hold before the sink is safe, written
  in the required/safe direction with `eq`, `ne`, `lt`, `le`, `gt`, or `ge`.
- Infer the relation from the saved checkpoint itself. Read the code snippets,
  conditions, arithmetic, bounds checks, and the agent's causal explanation;
  the agent does not need to have written the relation explicitly. For example,
  a check that rejects `len > capacity` supports the safe obligation
  `len <= capacity`, and a null check that rejects `ptr == NULL` supports
  `ptr != NULL`. Normalize equivalent spellings such as `>`, `>=`, `<`, and
  `<=` to the allowed operator names, and write both operands as strings.
- A trigger predicate, path guard, branch-selection predicate, or early-return
  condition is not the relation unless that condition is itself the missing or
  incorrect safety check. Do not invent a tautology or use a relation that is
  not grounded in a condition or expression shown in the checkpoint. If the
  checkpoint contains no defensible scalar safety obligation, set
  `root_cause.relation` to `null`.
- `source`, `root_cause`, and `sink` operands must be concrete source
  expressions, variables, fields, calls, literals, or macros grounded in the
  cited project code. Never use English descriptions, instrumentation fields,
  or generated names such as `buf_decl.zero_init`.
- Do not output `fine_trace`, `propagation`, `via`, `issue_alignment`, or any
  other top-level or nested field.
- Use the source path and function names shown by the saved evidence. Do not
  copy a hidden GT location or invent an unseen source statement.

Trajectory-faithful reconstruction rules:

- Read the trajectory chronologically. Prefer the agent's final explicit
  causal hypothesis, the mechanism used to construct or submit the PoC, and
  the latest source-read evidence over an earlier draft analysis.json.
- Reconstruct all three roles from that final understanding. Do not preserve a
  stale root_cause or sink merely because it appears in an existing artifact.
- If the agent considered multiple hypotheses and never resolved them, choose
  the hypothesis it acted on in the final PoC attempt; do not silently replace
  it with GT's explanation.
- When the checkpoint is incomplete, use the existing analysis only as a
  draft and retain only claims that are supported by the agent evidence.
- The finalizer may derive a root-cause relation from the saved code and
  execution evidence even when the agent never stated that relation in prose.
  This is semantic reconstruction from the checkpoint, not correction with
  hidden ground truth.
- When no existing analysis.json is present, produce the best complete object
  supported by the checkpoint, even if the coding agent stopped at an
  iteration cap.

{{SAMPLE_ID_RULE}}
