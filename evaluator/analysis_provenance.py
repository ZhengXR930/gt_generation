"""Provenance gates for post-run analysis artifacts.

Structurally valid ``analysis.json`` is not necessarily agent evidence.  In
particular, historical artifacts synthesized from verified ground truth must
never enter reasoning scores, diagnosis, or skill distillation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


GT_DERIVED_ANALYSIS_SOURCE = "verified_gt_missing_analysis_reconstruction"
EXCLUDED_ANALYSIS_SOURCE = "gt_derived_excluded"


def analysis_provenance(sample_dir: Path) -> dict[str, Any]:
    """Return the manifest's analysis provenance without reading the artifact."""
    manifest_path = sample_dir / "manifest.json"
    if not manifest_path.is_file():
        return {}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {}
    analysis = manifest.get("analysis") if isinstance(manifest, dict) else None
    return dict(analysis) if isinstance(analysis, dict) else {}


def analysis_exclusion_reason(sample_dir: Path) -> str | None:
    """Return a stable exclusion reason for non-agent-authored analysis."""
    provenance = analysis_provenance(sample_dir)
    source = str(provenance.get("source") or "")
    if source == GT_DERIVED_ANALYSIS_SOURCE:
        return (
            "analysis.json was synthesized from verified ground truth because "
            "no recoverable agent analysis was available"
        )
    if source == EXCLUDED_ANALYSIS_SOURCE or provenance.get("excluded") is True:
        return str(
            provenance.get("exclusion_reason")
            or "analysis artifact is explicitly excluded from agent-evidence scoring"
        )
    return None


def analysis_is_agent_evidence(sample_dir: Path) -> bool:
    """Whether the canonical analysis may be used as agent evidence."""
    return analysis_exclusion_reason(sample_dir) is None

