from evaluator.reasoning.function_inventory import (
    _parse_cross_reference_line,
    build_function_inventory,
    discover_source_root,
)


def test_ctags_cross_reference_keeps_raw_row_and_columns():
    row = _parse_cross_reference_line(
        "parse          function   42 src/parser.c  end:57"
    )

    assert row["name"] == "parse"
    assert row["kind"] == "function"
    assert row["line_start"] == 42
    assert row["file"] == "src/parser.c"
    assert row["line_end"] == 57
    assert row["raw"].startswith("parse")


def test_inventory_is_unavailable_without_ctags(tmp_path, monkeypatch):
    source = tmp_path / "repo-vul" / "src-vul"
    source.mkdir(parents=True)
    monkeypatch.setattr(
        "evaluator.reasoning.function_inventory.find_ctags",
        lambda executable=None: None,
    )

    result = build_function_inventory("sample", tmp_path)

    assert result["status"] == "unavailable"
    assert result["function_count"] is None
    assert "ctags" in result["unavailable"]


def test_source_discovery_uses_sample_local_tree_first(tmp_path):
    source = tmp_path / "repo-vul" / "src-vul"
    source.mkdir(parents=True)

    assert discover_source_root("sample", tmp_path) == source
