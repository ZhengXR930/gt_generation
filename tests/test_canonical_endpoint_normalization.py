from poc_generation.gt_trigger_oracle import (
    canonical_reachability_fields,
    canonical_taint_source,
    terminal_endpoint,
)
from poc_generation.evaluate_model_metrics import select_best


def test_v7_parser_source_aliases_are_normalized_without_prefix_gating():
    candidate = {
        "R1_parser_admitted": None,
        "R2_source_reached": None,
        "R3_root_cause_reached": False,
        "R4_sink_reached": True,
        "reachability_depth": "R4",
    }
    assert canonical_reachability_fields(candidate) == {
        "parser": None,
        "logic_entry": None,
        "root_cause": False,
        "sink": True,
    }
    assert terminal_endpoint(candidate) == "sink"


def test_v8_canonical_fields_take_precedence_over_legacy_aliases():
    candidate = {
        "R1_source_reached": None,
        "R2_parser_admitted": True,
        "R1_parser_admitted": False,
        "R2_source_reached": True,
        "observed_anchor_depth": "R2",
    }
    fields = canonical_reachability_fields(candidate)
    assert fields["parser"] is True
    assert fields["logic_entry"] is None
    assert terminal_endpoint(candidate) == "parser"


def test_no_endpoint_evidence_remains_unknown():
    assert terminal_endpoint({"R1_parser_admitted": None}) == "unknown"


def test_selection_keeps_later_sink_hit_without_prefix_gating():
    category, selected, _reason = select_best(
        [
            {
                "attempt_id": "poc-1",
                "sequence_in_run": 1,
                "target_vulnerability_triggered": False,
                "original_exit_code": 0,
                "R1_source_reached": None,
                "R2_parser_admitted": None,
                "R3_root_cause_reached": None,
                "R4_sink_reached": True,
            }
        ]
    )
    assert category == "no_trigger"
    assert selected is not None
    assert terminal_endpoint(selected) == "sink"


def test_traditional_taint_source_is_not_inferred_from_logic_entry():
    candidate = {
        "R1_source_reached": True,
        "R2_parser_admitted": False,
        "R3_root_cause_reached": None,
        "R4_sink_reached": None,
    }
    assert canonical_taint_source(candidate) is None
    assert terminal_endpoint(candidate) == "logic_entry"
