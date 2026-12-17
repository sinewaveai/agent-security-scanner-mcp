"""Count packaged YAML declarations and explicit provenance fields, without running rules."""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml


RULES_DIR = Path(__file__).resolve().parents[1] / "rules"
SOURCE_FIELDS = ("source", "source-rule-url", "source_rule_url", "source-url-open")


def _labels(value):
    """Accept a nonblank string or a list of strings, counting each label once."""
    entries = value if isinstance(value, list) else [value]
    return {v.strip() for v in entries if isinstance(v, str) and v.strip()}


def inventory(root=RULES_DIR, *, include_loader=False):
    ids = Counter()
    licenses = defaultdict(Counter)
    files = fixtures = list_entries = 0
    with_metadata = with_source = with_license = with_both = 0

    for path in sorted(root.rglob("*")):
        if path.suffix not in (".yaml", ".yml") or not path.is_file():
            continue
        if path.stem.endswith(".test"):
            fixtures += 1
            continue

        name = path.relative_to(root).as_posix()
        files += 1
        try:
            documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            # Parser diagnostics may include lines of the original document.
            raise ValueError(f"{name}: cannot read YAML ({type(exc).__name__})") from None
        if not documents:
            raise ValueError(f"{name}: empty YAML file")
        for document in documents:
            if isinstance(document, list):  # semantic-security.yaml
                rules = document
                list_entries += len(rules)
            elif isinstance(document, dict) and isinstance(document.get("rules"), list):
                rules = document["rules"]
            else:
                raise ValueError(f"{name}: expected a list or a rules list")

            for index, rule in enumerate(rules, start=1):
                rule_id = rule.get("id") if isinstance(rule, dict) else None
                if not isinstance(rule_id, str) or not rule_id.strip():
                    raise ValueError(f"{name}: missing rule ID at entry {index}")
                ids[rule_id] += 1
                metadata = rule.get("metadata", {})
                if not isinstance(metadata, dict):
                    raise ValueError(f"{name}: invalid metadata at entry {index}")
                source = any(_labels(metadata.get(key)) for key in SOURCE_FIELDS)
                labels = _labels(metadata.get("license"))
                with_metadata += bool(metadata)
                with_source += source
                with_license += bool(labels)
                with_both += source and bool(labels)
                for label in labels:
                    licenses[label][name] += 1

    if not ids:
        raise ValueError("No rule declarations found")
    report = {
        "rule_files": files,
        "test_files_skipped": fixtures,
        "declarations": sum(ids.values()),
        "top_level_list_declarations": list_entries,
        "distinct_ids": len(ids),
        "repeated_ids": sum(count > 1 for count in ids.values()),
        "with_metadata": with_metadata,
        "with_source": with_source,
        "with_license": with_license,
        "with_source_and_license": with_both,
        "licenses": {
            label: {"declarations": sum(paths.values()), "files": sorted(paths)}
            for label, paths in licenses.items()
        },
    }
    if include_loader:
        # Compare aggregate IDs without matching any source code. A repeated
        # ID cannot identify which of several declarations the loader used.
        from semgrep_loader import SemgrepRuleLoader

        loader = SemgrepRuleLoader(str(root))
        standard = loader.load_all_rules()
        taint = loader.get_taint_rules()
        loaded_ids = {rule.id for rule in standard + taint}
        report["default_loader"] = {
            "standard_entries": len(standard),
            "taint_entries": len(taint),
            "distinct_ids": len(loaded_ids),
            "declared_ids_absent": len(ids.keys() - loaded_ids),
            "diagnostics": loader.get_stats(),
        }
    return report


def check_pack(report, packages):
    """Check the actual npm pack list. This is not a general license clearance."""
    if not isinstance(packages, list) or len(packages) != 1 or not isinstance(packages[0], dict):
        raise ValueError("Expected one npm pack report")
    files = packages[0].get("files")
    if not isinstance(files, list):
        raise ValueError("Expected a files list in the npm pack report")
    paths = {f["path"] for f in files if isinstance(f, dict) and isinstance(f.get("path"), str)}
    if not any(path.startswith("rules/") for path in paths):
        raise ValueError("No rules in npm pack report")
    for label, summary in report["licenses"].items():
        if "semgrep rules license" in label.lower():
            included = paths.intersection("rules/" + name for name in summary["files"])
            if included:
                raise ValueError("Review tagged files before packaging: " + ", ".join(sorted(included)))


if __name__ == "__main__":
    sys.path.insert(0, str(RULES_DIR.parent))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include-loader", action="store_true",
                        help="Also report default loader counts without scanning any code")
    parser.add_argument("--check-pack", action="store_true",
                        help="Read npm pack --dry-run --json from stdin and check for Semgrep Rules License tags")
    args = parser.parse_args()
    try:
        report = inventory(include_loader=args.include_loader)
        print(json.dumps(report, indent=2, sort_keys=True))
        if args.check_pack:
            check_pack(report, json.load(sys.stdin))
    except (OSError, ValueError) as error:
        sys.exit(f"Rule inventory failed: {error}")
