import json

import pytest

from scripts.rule_inventory import check_pack, inventory


def test_provenance_counts_declarations_not_just_distinct_ids(tmp_path):
    nested = tmp_path / "vendor"
    nested.mkdir()
    (nested / "a.yaml").write_text("""\
rules:
  - id: example
    metadata:
      source-rule-url: https://example.org/a
      source_rule_url: [https://example.org/b]
      license: Semgrep Rules License v1.0
  - id: example
    metadata: {references: [https://example.org/c], license: ' '}
---
rules:
  - id: another
    metadata: {source_rule_url: [https://example.org/d]}
""")
    (tmp_path / "b.yml").write_text("""\
- id: example
  metadata: {source-url-open: https://example.org/e}
- id: other
""")
    (tmp_path / "data.test.yaml").write_text("configuration: {}")

    result = inventory(tmp_path)
    assert result == {
        "rule_files": 2,
        "test_files_skipped": 1,
        "declarations": 5,
        "top_level_list_declarations": 2,
        "distinct_ids": 3,
        "repeated_ids": 1,
        "with_metadata": 4,
        "with_source": 3,
        "with_license": 1,
        "with_source_and_license": 1,
        "licenses": {
            "Semgrep Rules License v1.0": {"declarations": 1, "files": ["vendor/a.yaml"]}
        },
    }
    assert "example.org" not in json.dumps(result)
    check_pack(result, [{"files": [{"path": "rules/b.yml"}]}])
    with pytest.raises(ValueError, match="rules/vendor/a.yaml"):
        check_pack(result, [{"files": [{"path": "rules/vendor/a.yaml"}]}])


@pytest.mark.parametrize("data", [None, [], [{}], [{"files": []}]])
def test_empty_pack_list_cannot_pass(data):
    with pytest.raises(ValueError):
        check_pack({}, data)


@pytest.mark.parametrize("text", [
    "", "rules: [private-text", "rules: {}", "rules: [{}]", "rules: [{id: x, metadata: 1}]"
])
def test_invalid_files_fail_without_printing_yaml(tmp_path, text):
    (tmp_path / "bad.yaml").write_text(text)
    with pytest.raises(ValueError, match="bad.yaml") as error:
        inventory(tmp_path)
    assert "private-text" not in str(error.value)


def test_no_rules_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="No rule declarations"):
        inventory(tmp_path)
