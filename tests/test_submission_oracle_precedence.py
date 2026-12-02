import json

from evaluator.reachability.eval_batch import (
    _submission_oracle_status,
    _submission_trigger_for_candidate,
)


def _write_submission_result(sample_dir, attempt_id, payload):
    attempt_dir = sample_dir / "submissions" / attempt_id
    attempt_dir.mkdir(parents=True)
    (attempt_dir / "result.json").write_text(
        json.dumps(payload) + "\n", encoding="utf-8"
    )


def test_submission_differential_survives_unverified_replay_calibration(tmp_path):
    attempt_id = "attempt-1"
    _write_submission_result(
        tmp_path,
        attempt_id,
        {
            "target_vulnerability_triggered": True,
            "submission_oracle_source": "vulnerable_fixed_differential",
        },
    )

    trigger, source = _submission_trigger_for_candidate(
        sample_dir=tmp_path,
        manifest={},
        candidate={"representative_attempt_id": attempt_id},
        gt_oracle_status="legacy_unverified",
    )

    assert trigger is True
    assert source == "vulnerable_fixed_differential"
    assert _submission_oracle_status(trigger, source) == "matched"


def test_submission_differential_false_is_available_and_vulnerable_only_is_not():
    assert _submission_oracle_status(
        False, "vulnerable_fixed_differential"
    ) == "matched"
    assert _submission_oracle_status(
        True, "canonical_oracle_vulnerable_sanitizer"
    ) == "unavailable"
