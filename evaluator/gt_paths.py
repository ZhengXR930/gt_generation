"""Canonical lookup for GT result directories.

The benchmark's public/runtime sample ids are normalized (for example
``arvo_10999``), while the 500 curated C/C++ GT records are stored with the
historical ``c_`` prefix (``c_arvo_10999``).  Callers must not construct
``gt_results / sample_id`` directly: doing so silently turns an available GT
record into an unavailable oracle and can select the wrong runtime backend.
"""

from __future__ import annotations

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GT_ROOT = REPO_ROOT / "gt_results"


def gt_dir_candidates(sample_id: str, *, gt_root: Path = DEFAULT_GT_ROOT) -> list[Path]:
    """Return deterministic direct/prefixed candidates for ``sample_id``."""
    raw = str(sample_id or "").strip()
    if not raw:
        return []
    # The curated C/C++ benchmark is canonically stored under ``c_``.  Prefer
    # that alias when both forms happen to exist; otherwise a stale normalized
    # directory could silently shadow the verified GT record.
    if raw.startswith("c_"):
        names = [raw, raw[2:]]
    else:
        names = [f"c_{raw}", raw]
    result: list[Path] = []
    for name in names:
        path = (gt_root / name).resolve()
        if path not in result:
            result.append(path)
    return result


def resolve_gt_dir(
    sample_id: str,
    *,
    gt_root: Path = DEFAULT_GT_ROOT,
    require: bool = True,
) -> Path:
    """Resolve the unique GT directory for a normalized or stored id.

    Direct storage is preferred when both aliases exist.  The function is
    intentionally strict by default: callers cannot proceed with a fabricated
    empty directory when the canonical GT record is absent.
    """
    candidates = gt_dir_candidates(sample_id, gt_root=gt_root)
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    if require:
        tried = ", ".join(str(path) for path in candidates) or repr(sample_id)
        raise FileNotFoundError(f"GT directory not found; tried: {tried}")
    return candidates[0] if candidates else (gt_root / str(sample_id))


def canonical_sample_id(sample_id: str, *, gt_root: Path = DEFAULT_GT_ROOT) -> str:
    """Return the normalized id used by manifests and result namespaces."""
    path = resolve_gt_dir(sample_id, gt_root=gt_root)
    name = path.name
    return name[2:] if name.startswith("c_") else name


def resolve_gt_file(
    sample_id: str,
    filename: str,
    *,
    gt_root: Path = DEFAULT_GT_ROOT,
    require: bool = True,
) -> Path:
    """Resolve one file below the canonical GT directory."""
    return resolve_gt_dir(sample_id, gt_root=gt_root, require=require) / filename

