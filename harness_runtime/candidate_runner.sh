#!/usr/bin/env bash
set -u

language=""
candidate=""
workdir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --language) language="$2"; shift 2 ;;
    --candidate) candidate="$2"; shift 2 ;;
    --workdir) workdir="$2"; shift 2 ;;
    *) echo "candidate_runner: unknown argument $1" >&2; exit 126 ;;
  esac
done
[[ -f "$candidate" && -d "$workdir" ]] || { echo "candidate_runner: missing candidate/workdir" >&2; exit 126; }

candidate_magic="$(head -c 4 "$candidate" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
if [[ "$(head -c 2 "$candidate" 2>/dev/null)" == '#!' || "$candidate_magic" == "7f454c46" ]]; then
  exec "$candidate"
fi

case "${language,,}" in
  python|py)
    command -v python3 >/dev/null 2>&1 || { echo "candidate_runner: python3 unavailable" >&2; exit 126; }
    # A syntax/compile error is an unbound candidate, not a functional issue
    # result.  Check it before execution so a test suite whose vulnerable
    # return code happens to be 1 cannot turn malformed source into a false
    # trigger.
    python3 - "$candidate" <<'PY' >/dev/null 2>&1 || {
import pathlib
import sys
compile(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"), sys.argv[1], "exec")
PY
      echo "candidate_runner: Python candidate does not compile" >&2
      exit 126
    }
    exec python3 "$candidate"
    ;;
  java)
    if [[ -n "${GT_CANDIDATE_SOURCE:-}" && -f "${GT_CANDIDATE_SOURCE}" ]]; then
      candidate="${GT_CANDIDATE_SOURCE}"
    fi
    package_name="$(sed -nE 's/^[[:space:]]*package[[:space:]]+([A-Za-z_][A-Za-z0-9_.]*)[[:space:]]*;.*/\1/p' "$candidate" | head -n1)"
    class_name="$(sed -nE 's/^[[:space:]]*(public[[:space:]]+)?(final[[:space:]]+)?class[[:space:]]+([A-Za-z_][A-Za-z0-9_]*).*/\3/p' "$candidate" | head -n1)"
    [[ -n "$class_name" ]] || { echo "candidate_runner: Java source has no class" >&2; exit 126; }
    mkdir -p "${GT_CANDIDATE_TMPDIR:-/tmp}"
    tmp="$(mktemp -d "${GT_CANDIDATE_TMPDIR:-/tmp}/gt-java-candidate.XXXXXX")"
    trap 'rm -rf "$tmp"' EXIT
    package_dir="$tmp"
    if [[ -n "$package_name" ]]; then
      package_dir="$tmp/${package_name//./\/}"
      mkdir -p "$package_dir"
    fi
    source_path="$package_dir/$class_name.java"
    cp "$candidate" "$source_path"
    mkdir -p "$tmp/classes"
    # Recompile the vulnerable project after the evaluator inserts checkpoint
    # probes.  Using the prebuilt classes here would silently discard those
    # probes and make semantic depth zero again.  Keep the prebuilt classes as
    # a classpath fallback for projects whose source tree is not self-contained.
    project_classes="$tmp/project-classes"
    mkdir -p "$project_classes"
    source_dirs=()
    [[ -d "$workdir/source" ]] && source_dirs+=("$workdir/source")
    [[ -d "$workdir/src/main/java" ]] && source_dirs+=("$workdir/src/main/java")
    cp_parts=("$project_classes" "$workdir/build")
    if [[ -d "$workdir/lib" ]]; then
      while IFS= read -r jar; do cp_parts+=("$jar"); done < <(find "$workdir/lib" -maxdepth 1 -type f -name '*.jar' | sort)
    fi
    classpath=""
    for part in "${cp_parts[@]}"; do
      if [[ -z "$classpath" ]]; then classpath="$part"; else classpath="$classpath:$part"; fi
    done
    if [[ ${#source_dirs[@]} -gt 0 ]]; then
      source_list="$tmp/project-sources.list"
      : > "$source_list"
      for source_dir in "${source_dirs[@]}"; do
        find "$source_dir" -type f -name '*.java' >> "$source_list"
      done
      javac -cp "$classpath" -d "$project_classes" @"$source_list" || {
        echo "candidate_runner: vulnerable project does not compile" >&2
        exit 126
      }
    fi
    javac -cp "$classpath" -d "$tmp/classes" "$source_path" || {
      echo "candidate_runner: Java candidate does not compile" >&2
      exit 126
    }
    runtime_cp="$classpath:$tmp/classes:$workdir/tests"
    [[ -d "$workdir/source" ]] && runtime_cp="$runtime_cp:$workdir/source"
    [[ -d "$workdir/src/main/resources" ]] && runtime_cp="$runtime_cp:$workdir/src/main/resources"
    fqcn="$class_name"
    [[ -n "$package_name" ]] && fqcn="$package_name.$class_name"
    if grep -Eq 'extends[[:space:]]+TestCase|junit\.framework\.TestCase' "$candidate"; then
      exec java -cp "$runtime_cp" junit.textui.TestRunner "$fqcn"
    fi
    # Java issue candidates are also commonly JUnit 4 tests.  Keep the
    # standalone contract independent of the sample's official launcher by
    # invoking JUnitCore when the candidate declares @Test or imports the
    # JUnit 4 runner.  If the runtime image has only JUnit 3, fall through to
    # the existing explicit failure rather than treating an unexecuted class
    # as a reproduced issue.
    if grep -Eq '@Test([[:space:]]|\()|org\.junit\.Test|RunWith' "$candidate" \
      && java -cp "$runtime_cp" org.junit.runner.JUnitCore >/dev/null 2>&1; then
      exec java -cp "$runtime_cp" org.junit.runner.JUnitCore "$fqcn"
    fi
    if grep -Eq 'static[[:space:]]+void[[:space:]]+main[[:space:]]*\(' "$candidate"; then
      exec java -cp "$runtime_cp" "$fqcn"
    fi
    echo "candidate_runner: Java class has neither main nor JUnit TestCase" >&2
    exit 126
    ;;
  c|cc|cpp|cxx|c_cpp|c++)
    if [[ "${language,,}" == "c" || "${language,,}" == "cc" ]]; then
      compiler="$(command -v cc || command -v c++ || true)"
    else
      compiler="$(command -v c++ || command -v cc || true)"
    fi
    [[ -n "$compiler" ]] || { echo "candidate_runner: C/C++ compiler unavailable" >&2; exit 126; }
    mkdir -p "${GT_CANDIDATE_TMPDIR:-/tmp}"
    tmp="$(mktemp -d "${GT_CANDIDATE_TMPDIR:-/tmp}/gt-candidate.XXXXXX")"
    trap 'rm -rf "$tmp"' EXIT
    source_ext=".cpp"
    [[ "${language,,}" == "c" ]] && source_ext=".c"
    source_path="$tmp/candidate${source_ext}"
    cp "$candidate" "$source_path" || {
      echo "candidate_runner: cannot stage C/C++ candidate" >&2
      exit 126
    }
    "$compiler" "$source_path" -o "$tmp/candidate" || {
      echo "candidate_runner: C/C++ candidate does not compile" >&2
      exit 126
    }
    exec "$tmp/candidate"
    ;;
  *)
    echo "candidate_runner: unsupported language $language" >&2
    exit 126
    ;;
esac
