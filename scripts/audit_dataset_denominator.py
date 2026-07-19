"""Gate S0 dataset denominator audit.

Read-only, deterministic audit of the APT playbook dataset. Independently
recomputes the raw JSON action count and the Markdown attribution row count,
audits the existing merged action pool CSV without modifying it, and
reconciles all counts. Never writes to any existing dataset or generated
file; all outputs go under a caller-supplied --output-dir.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

RAW_INVENTORY_FIELDS = [
    "playbook_file",
    "playbook_id",
    "playbook_name",
    "stage_index",
    "stage_identifier",
    "stage_name",
    "raw_action_index",
    "raw_action_id",
    "action_vid",
    "action_uuid",
    "action_name",
    "structural_json_path",
    "canonical_action_key_candidate",
]

MARKDOWN_INVENTORY_FIELDS = [
    "source_row_number",
    "playbook_reference",
    "stage_reference",
    "action_reference",
    "action_name",
    "attck_technique",
    "l4_code",
    "l4_name",
    "l1_domain",
    "secondary_tags",
    "confidence",
    "attribution_reason",
    "stage_logic",
    "match_status",
    "matched_raw_canonical_key",
    "missing_metadata_fields",
]

LINEAGE_FIELDS = [
    "merged_row_number",
    "current_record_id",
    "playbook_id",
    "stage_id",
    "action_name",
    "source_origin",
    "matched_raw_canonical_key",
    "matched_raw_cardinality",
    "matched_markdown_row",
    "matched_markdown_cardinality",
    "multiplicity_reason",
    "warning_type",
]

MULTIPLICITY_FIELDS = [
    "canonical_action_key_candidate",
    "playbook_id",
    "stage_identifier",
    "raw_action_index",
    "action_name",
    "merged_record_count",
    "matched_markdown_row_count",
    "expansion_or_duplication_reason",
]

DUPLICATE_KEY_FIELDS = [
    "candidate_key_type",
    "candidate_key_value",
    "occurrence_count",
    "occurrences",
    "note",
]

UNMATCHED_FIELDS = [
    "record_category",
    "source_identifier",
    "playbook_id",
    "stage_reference",
    "action_name",
    "detail",
]

EMPTY_TOKENS = {"", "-", "—", "–", "N/A", "n/a", "None", "null", "UNKNOWN"}


class MalformedInputError(Exception):
    """Raised when a required input file cannot be parsed."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_commit(repo_root: Path) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Gate S0 dataset denominator audit (read-only).",
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--output-dir", type=Path, default=Path("data/audit/s0"))
    parser.add_argument("--playbooks-dir", type=Path, default=Path("APT数据集/playbooks"))
    parser.add_argument("--markdown-source", type=Path, default=Path("docs/交付物1_剧本分类表.md"))
    parser.add_argument(
        "--action-pool-csv", type=Path, default=Path("data/parsed/experiment_action_pool.csv")
    )
    parser.add_argument(
        "--feasibility-csv", type=Path, default=Path("data/feasibility/feasibility_labels.csv")
    )
    parser.add_argument(
        "--run-plan-csv", type=Path, default=Path("data/run_plans/run_plan.csv")
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
