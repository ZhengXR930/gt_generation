# Manual source probes

These probes are hand-authored for ten samples.  The runner does not infer a
function, parse `ground_truth.json`, or convert a source operand into a GDB
expression.  Each probe explicitly names its binary, breakpoint, and runtime
values to print.  Its output is raw dynamic evidence; a human reviews whether
the captured range/provenance matches the PoC.
