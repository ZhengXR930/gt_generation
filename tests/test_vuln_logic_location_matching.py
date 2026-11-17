import json

from evaluator.reasoning.vuln_logic_scoring import (
    ExpressionNormalizer,
    _match_all_operands,
    _match_relation,
    score_vuln_logic,
)


def _write_gt(tmp_path, *, source_function):
    documents = {
        "ground_truth.json": {
            "sample_id": "sample",
            "source": {
                "file": "src/librawspeed/decompressors/VC5Decompressor.cpp",
                "function": source_function,
                "line": 382,
                "var": "tag",
                "operands": ["tag"],
            },
            "root_cause": {"file": "bug.cc", "function": "root", "line": 20},
            "sink": {"file": "bug.cc", "function": "sink", "line": 30},
            "fine_trace": [],
        },
        "verified_invariants.json": {
            "root_cause_criterion": {"invariant_id": "N-ROOT"},
            "nodes": [
                {
                    "invariant_id": "N-SOURCE",
                    "role": "source",
                    "file": "src/librawspeed/decompressors/VC5Decompressor.cpp",
                    "function": source_function,
                    "line": 382,
                    "operands": ["tag"],
                    "relation": {"op": "eq", "left": "tag", "right": "tag"},
                },
                {
                    "invariant_id": "N-ROOT",
                    "role": "root_cause",
                    "file": "bug.cc",
                    "function": "root",
                    "line": 20,
                    "operands": ["len", "cap"],
                    "relation": {"op": "lt", "left": "len", "right": "cap"},
                },
                {
                    "invariant_id": "N-SINK",
                    "role": "sink",
                    "file": "bug.cc",
                    "function": "sink",
                    "line": 30,
                    "operands": ["idx", "cap"],
                    "relation": {"op": "lt", "left": "idx", "right": "cap"},
                },
            ],
            "edges": [
                {
                    "invariant_id": "E-SOURCE-ROOT",
                    "from_node": "N-SOURCE",
                    "to_node": "N-ROOT",
                    "type": "data",
                    "operands": ["tag"],
                    "relation": {"op": "eq", "left": "tag", "right": "tag"},
                },
                {
                    "invariant_id": "E-ROOT-SINK",
                    "from_node": "N-ROOT",
                    "to_node": "N-SINK",
                    "type": "data",
                    "operands": ["len"],
                    "relation": {"op": "eq", "left": "len", "right": "len"},
                },
            ],
        },
        "field_bindings.json": {"bindings": {}},
    }
    for name, value in documents.items():
        (tmp_path / name).write_text(json.dumps(value), encoding="utf-8")


def _logic(function):
    return {
        "source": {
            "file": "librawspeed/src/librawspeed/decompressors/VC5Decompressor.cpp",
            "function": function,
            "line": 382,
            "operands": ["tag"],
        },
        "root_cause": {
            "file": "bug.cc",
            "function": "root",
            "line": 20,
            "operands": ["len", "cap"],
            "relation": {"op": "lt", "left": "len", "right": "cap"},
        },
        "sink": {
            "file": "bug.cc",
            "function": "sink",
            "line": 30,
            "operands": ["idx", "cap"],
            "relation": {"op": "lt", "left": "idx", "right": "cap"},
        },
        "propagation": [],
    }


def test_location_accepts_unqualified_cpp_member_name(tmp_path):
    _write_gt(tmp_path, source_function="rawspeed::VC5Decompressor::parseVC5")

    result = score_vuln_logic("sample", _logic("parseVC5"), gt_dir=tmp_path)

    assert result["dimension_scores"]["source"]["loc"] == 1


def test_location_keeps_distinct_scoped_functions_apart(tmp_path):
    _write_gt(tmp_path, source_function="left::Parser::parse")

    result = score_vuln_logic("sample", _logic("right::Parser::parse"), gt_dir=tmp_path)

    assert result["dimension_scores"]["source"]["loc"] == 0


def test_relation_requires_full_expression_match():
    normalizer = ExpressionNormalizer({})
    comparison = _match_relation(
        {"op": "eq", "left": "a + b", "right": "c"},
        {"op": "eq", "left": "a - b", "right": "c"},
        normalizer,
        allow_flipped=False,
    )
    assert comparison["matched"] is False
    assert comparison["mode"] == "miss"


def test_expression_ast_matches_casted_index_without_collapsing_operators():
    normalizer = ExpressionNormalizer({})
    assert normalizer.compare(
        "s->data[length]",
        "((unsigned char *)s->data)[length]",
    )["matched"] is True
    assert normalizer.compare("a + b", "a - b")["matched"] is False


def test_expression_ast_preserves_call_arguments_and_strips_annotation():
    normalizer = ExpressionNormalizer({})
    assert normalizer.compare(
        "!hb_unsigned_mul_overflows(depth, tuple_count)",
        "!hb_unsigned_mul_overflows (depth, tuple_count)",
    )["matched"] is True
    assert normalizer.compare(
        "idmap_path - p2 + 1 (strlcpy size)",
        "idmap_path - p2 + 1",
    )["matched"] is True


def test_unavailable_gt_relation_does_not_require_agent_relation():
    comparison = _match_relation(
        None,
        {"op": "eq", "left": "anything", "right": "anything"},
        ExpressionNormalizer({}),
        allow_flipped=True,
    )
    assert comparison["required"] is False
    assert comparison["matched"] is None


def test_relation_matches_logical_complement_without_changing_operands():
    comparison = _match_relation(
        {"op": "lt", "left": "span", "right": "capacity"},
        {"op": "ge", "left": "span", "right": "capacity"},
        ExpressionNormalizer({}),
        allow_flipped=True,
    )

    assert comparison["matched"] is True
    assert comparison["mode"] == "complement"


def test_relation_matches_complement_after_swapping_sides():
    comparison = _match_relation(
        {"op": "lt", "left": "span", "right": "capacity"},
        {"op": "le", "left": "capacity", "right": "span"},
        ExpressionNormalizer({}),
        allow_flipped=True,
    )

    assert comparison["matched"] is True
    assert comparison["mode"] == "complement_swapped"


def test_operand_matching_is_one_to_one_and_reports_extras():
    comparison = _match_all_operands(
        ["length", "capacity"],
        ["length", "capacity", "options"],
        ExpressionNormalizer({}),
    )

    assert comparison["matched"] is True
    assert comparison["matching"] == "one_to_one"
    assert comparison["used_agent_indices"] == [0, 1]
    assert comparison["extra_agent_operands"] == ["options"]
    assert comparison["extra_agent_operand_count"] == 1
    assert comparison["operand_recall"] == 1.0
    assert comparison["operand_precision"] == 2 / 3


def test_operand_matching_does_not_reuse_one_agent_operand():
    comparison = _match_all_operands(
        ["length", "capacity"],
        ["length"],
        ExpressionNormalizer({}),
    )

    assert comparison["matched"] is False
    assert comparison["matched_count"] == 1
    assert comparison["details"][1]["matched"] is False


def test_propagation_is_retained_but_not_scored(tmp_path):
    _write_gt(tmp_path, source_function="parseVC5")
    logic = _logic("parseVC5")
    logic["propagation"] = [
        {
            "from": {"file": "bug.cc", "function": "root", "line": 20, "operands": ["len"]},
            "to": {"file": "bug.cc", "function": "sink", "line": 30, "operands": ["idx"]},
            "type": "data",
            "via": ["len"],
            "relation": {"op": "eq", "left": "len", "right": "len"},
        },
        # Source->root is deliberately present but outside propagation scope.
        {
            "from": {
                "file": "src/librawspeed/decompressors/VC5Decompressor.cpp",
                "function": "parseVC5",
                "line": 382,
                "operands": ["tag"],
            },
            "to": {"file": "bug.cc", "function": "root", "line": 20, "operands": ["len"]},
            "type": "data",
            "via": ["tag"],
            "relation": {"op": "eq", "left": "tag", "right": "tag"},
        },
    ]
    result = score_vuln_logic("sample", logic, gt_dir=tmp_path)
    assert result["propagation_evaluation_status"] == "not_scored"
    assert result["dimension_scores"]["propagation"]["mode"] == "not_scored"
    assert result["dimension_scores"]["propagation"]["loc"] is None
    assert result["dimension_scores"]["propagation"]["full"] is None
