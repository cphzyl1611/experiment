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
    "source_file",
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


def normalize_name(value: object) -> str:
    text = "" if value is None else str(value)
    text = text.replace("<br>", " ").replace("<br/>", " ").replace("\r", " ").replace("\n", " ")
    text = re.sub(r"\s+", " ", text).strip()
    return text.casefold()


def discover_playbook_files(playbooks_dir: Path) -> list[Path]:
    if not playbooks_dir.exists():
        return []
    return sorted(playbooks_dir.glob("*.json"), key=lambda p: p.name)


def load_playbook_payload(path: Path) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MalformedInputError(f"{path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise MalformedInputError(f"{path}: top-level JSON value is not an object")
    return payload


def _relative(path: Path, repo_root: Path) -> str:
    try:
        return str(path.relative_to(repo_root))
    except ValueError:
        return str(path)


def build_raw_action_inventory(
    playbook_paths: list[Path], repo_root: Path
) -> tuple[list[dict], list[dict]]:
    rows: list[dict] = []
    issues: list[dict] = []

    for path in playbook_paths:
        payload = load_playbook_payload(path)
        playbook_file = _relative(path, repo_root)
        playbook_id = str(payload.get("vid") or payload.get("id") or path.stem)
        playbook_name = str(payload.get("name") or "")

        stages_key = "pipeline" if "pipeline" in payload else "sequence_steps"
        stages = payload.get(stages_key) or payload.get("pipeline") or payload.get("sequence_steps") or []
        if not isinstance(stages, list):
            issues.append({"playbook_file": playbook_file, "issue": "pipeline/sequence_steps is not a list"})
            stages = []

        for stage_index, stage in enumerate(stages, start=1):
            if not isinstance(stage, dict):
                issues.append(
                    {"playbook_file": playbook_file, "issue": f"stage at position {stage_index} is not an object"}
                )
                continue
            raw_stage_order = stage.get("step") or stage.get("order") or stage_index
            try:
                stage_order = int(raw_stage_order)
            except (TypeError, ValueError):
                stage_order = stage_index
            stage_identifier = f"S{stage_order:02d}"
            stage_name = str(stage.get("name") or stage.get("desc") or "")

            actions = stage.get("actions") or []
            if not isinstance(actions, list):
                issues.append(
                    {
                        "playbook_file": playbook_file,
                        "issue": f"stage {stage_index} ({stage_identifier}) actions is not a list",
                    }
                )
                actions = []

            raw_action_index = 0
            for action in actions:
                if not isinstance(action, dict):
                    issues.append(
                        {
                            "playbook_file": playbook_file,
                            "issue": f"stage {stage_index} ({stage_identifier}) contains a non-object action entry",
                        }
                    )
                    continue
                raw_action_index += 1
                action_vid = str(action.get("vid") or "")
                action_uuid = str(action.get("uuid") or "")
                raw_action_id = action_vid or action_uuid
                action_name = str(action.get("name") or "")
                canonical_key = f"{playbook_id}::{stage_identifier}::A{raw_action_index:03d}"
                structural_path = f"$.{stages_key}[{stage_index - 1}].actions[{raw_action_index - 1}]"

                rows.append(
                    {
                        "playbook_file": playbook_file,
                        "playbook_id": playbook_id,
                        "playbook_name": playbook_name,
                        "stage_index": str(stage_index),
                        "stage_identifier": stage_identifier,
                        "stage_name": stage_name,
                        "raw_action_index": str(raw_action_index),
                        "raw_action_id": raw_action_id,
                        "action_vid": action_vid,
                        "action_uuid": action_uuid,
                        "action_name": action_name,
                        "structural_json_path": structural_path,
                        "canonical_action_key_candidate": canonical_key,
                    }
                )

    rows.sort(key=lambda r: (r["playbook_id"], int(r["stage_index"]), int(r["raw_action_index"])))
    return rows, issues


_PLAYBOOK_HEADER_RE = re.compile(r"^##\s*剧本\s+(\d+)\s*[：:]\s*(.+?)\s*$")
_STAGE_HEADER_RE = re.compile(r"^###\s*阶段\s*(\d+)\s*[：:]\s*(.+?)\s*$")
_ATTRIBUTION_FIELDS_FOR_COMPLETENESS = ("attck_technique", "l4_code", "l4_name", "l1_domain", "stage_logic")


def _split_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        return []
    return [part.strip() for part in stripped.strip("|").split("|")]


def _is_placeholder(value: str) -> bool:
    return value.strip() in EMPTY_TOKENS


def parse_markdown_attribution(text: str, source_file: str) -> list[dict]:
    rows: list[dict] = []
    current_playbook_id = ""
    current_stage_identifier = ""
    action_reference = 0

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()

        playbook_match = _PLAYBOOK_HEADER_RE.match(line)
        if playbook_match:
            current_playbook_id = playbook_match.group(1)
            current_stage_identifier = ""
            action_reference = 0
            continue

        stage_match = _STAGE_HEADER_RE.match(line)
        if stage_match:
            stage_order = int(stage_match.group(1))
            current_stage_identifier = f"S{stage_order:02d}"
            action_reference = 0
            continue

        cells = _split_table_row(line)
        if len(cells) < 9:
            continue
        if cells[0] == "动作" or set(cells[0]) <= {"-"}:
            continue
        if not current_playbook_id or not current_stage_identifier:
            continue

        action_reference += 1
        (
            action_name,
            attck_technique,
            l4_code,
            l4_name,
            l1_domain,
            secondary_tags,
            confidence,
            attribution_reason,
            stage_logic,
        ) = cells[:9]

        field_values = {
            "attck_technique": attck_technique,
            "l4_code": l4_code,
            "l4_name": l4_name,
            "l1_domain": l1_domain,
            "stage_logic": stage_logic,
        }
        missing = [name for name in _ATTRIBUTION_FIELDS_FOR_COMPLETENESS if _is_placeholder(field_values[name])]

        rows.append(
            {
                "source_row_number": line_number,
                "playbook_reference": current_playbook_id,
                "stage_reference": current_stage_identifier,
                "action_reference": str(action_reference),
                "action_name": action_name,
                "attck_technique": attck_technique,
                "l4_code": l4_code,
                "l4_name": l4_name,
                "l1_domain": l1_domain,
                "secondary_tags": secondary_tags,
                "confidence": confidence,
                "attribution_reason": attribution_reason,
                "stage_logic": stage_logic,
                "match_status": "",
                "matched_raw_canonical_key": "",
                "missing_metadata_fields": ";".join(missing),
                "source_file": source_file,
            }
        )

    return rows


def build_raw_name_index(raw_rows: list[dict]) -> dict[tuple[str, str, str], list[str]]:
    index: dict[tuple[str, str, str], list[str]] = {}
    for row in raw_rows:
        key = (row["playbook_id"], row["stage_identifier"], normalize_name(row["action_name"]))
        index.setdefault(key, []).append(row["canonical_action_key_candidate"])
    for candidates in index.values():
        candidates.sort()
    return index


def known_playbook_ids(raw_rows: list[dict]) -> set[str]:
    return {row["playbook_id"] for row in raw_rows}


def known_stage_identifiers_by_playbook(raw_rows: list[dict]) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for row in raw_rows:
        result.setdefault(row["playbook_id"], set()).add(row["stage_identifier"])
    return result


def match_markdown_rows(markdown_rows: list[dict], raw_rows: list[dict]) -> list[dict]:
    raw_name_index = build_raw_name_index(raw_rows)
    playbook_ids = known_playbook_ids(raw_rows)
    stages_by_playbook = known_stage_identifiers_by_playbook(raw_rows)

    matched: list[dict] = []
    for row in markdown_rows:
        new_row = dict(row)
        playbook_id = row["playbook_reference"]
        stage_id = row["stage_reference"]

        if playbook_id not in playbook_ids:
            new_row["match_status"] = "PLAYBOOK_NOT_FOUND"
            new_row["matched_raw_canonical_key"] = ""
        elif stage_id not in stages_by_playbook.get(playbook_id, set()):
            new_row["match_status"] = "STAGE_NOT_FOUND_IN_PLAYBOOK"
            new_row["matched_raw_canonical_key"] = ""
        else:
            key = (playbook_id, stage_id, normalize_name(row["action_name"]))
            candidates = raw_name_index.get(key, [])
            if candidates:
                new_row["match_status"] = "EXACT_MATCH"
                new_row["matched_raw_canonical_key"] = candidates[0]
            else:
                new_row["match_status"] = "NO_EXACT_NAME_MATCH_IN_STAGE"
                new_row["matched_raw_canonical_key"] = ""
        matched.append(new_row)
    return matched


def build_markdown_name_index(markdown_rows: list[dict]) -> dict[tuple[str, str, str], list[int]]:
    index: dict[tuple[str, str, str], list[int]] = {}
    for row in markdown_rows:
        key = (row["playbook_reference"], row["stage_reference"], normalize_name(row["action_name"]))
        index.setdefault(key, []).append(row["source_row_number"])
    for candidates in index.values():
        candidates.sort()
    return index


def classify_merged_record_origin(source_file_value: str) -> str:
    value = source_file_value or ""
    parts = [part.strip() for part in value.split(";") if part.strip()]
    has_md = any(part.endswith(".md") for part in parts)
    has_json = any(part.endswith(".json") for part in parts)
    if has_md and has_json:
        return "markdown_and_json_matched"
    if has_md:
        return "markdown_only_unmatched"
    if has_json:
        return "json_only_unmatched"
    return "unknown_origin"


def build_merged_record_lineage(
    action_pool_rows: list[dict],
    raw_name_index: dict[tuple[str, str, str], list[str]],
    markdown_name_index: dict[tuple[str, str, str], list[int]],
) -> list[dict]:
    lineage: list[dict] = []
    for row_number, row in enumerate(action_pool_rows, start=1):
        playbook_id = row.get("playbook_id", "")
        stage_id = row.get("stage_id", "")
        action_name = row.get("action_name", "")
        key = (playbook_id, stage_id, normalize_name(action_name))

        raw_candidates = raw_name_index.get(key, [])
        matched_raw_cardinality = len(raw_candidates)
        matched_raw_canonical_key = raw_candidates[0] if raw_candidates else ""

        md_candidates = markdown_name_index.get(key, [])
        matched_markdown_cardinality = len(md_candidates)
        matched_markdown_row = str(md_candidates[0]) if md_candidates else ""

        if matched_raw_cardinality == 1:
            multiplicity_reason = "single_raw_match"
        elif matched_raw_cardinality == 0:
            multiplicity_reason = "zero_raw_match"
        else:
            multiplicity_reason = "ambiguous_raw_name_collision"

        warnings = []
        if matched_raw_cardinality == 0:
            warnings.append("no_raw_match")
        if matched_markdown_cardinality == 0:
            warnings.append("no_markdown_row")

        lineage.append(
            {
                "merged_row_number": str(row_number),
                "current_record_id": row.get("action_id", ""),
                "playbook_id": playbook_id,
                "stage_id": stage_id,
                "action_name": action_name,
                "source_origin": classify_merged_record_origin(row.get("source_file", "")),
                "matched_raw_canonical_key": matched_raw_canonical_key,
                "matched_raw_cardinality": str(matched_raw_cardinality),
                "matched_markdown_row": matched_markdown_row,
                "matched_markdown_cardinality": str(matched_markdown_cardinality),
                "multiplicity_reason": multiplicity_reason,
                "warning_type": ";".join(warnings),
            }
        )
    return lineage


def build_raw_action_multiplicity(
    raw_rows: list[dict],
    lineage_rows: list[dict],
    markdown_name_index: dict[tuple[str, str, str], list[int]],
) -> list[dict]:
    merged_counts: dict[str, int] = {}
    for row in lineage_rows:
        key = row["matched_raw_canonical_key"]
        if key:
            merged_counts[key] = merged_counts.get(key, 0) + 1

    result: list[dict] = []
    for raw_row in raw_rows:
        canonical_key = raw_row["canonical_action_key_candidate"]
        merged_record_count = merged_counts.get(canonical_key, 0)
        md_key = (raw_row["playbook_id"], raw_row["stage_identifier"], normalize_name(raw_row["action_name"]))
        matched_markdown_row_count = len(markdown_name_index.get(md_key, []))

        if merged_record_count == 1:
            reason = "single_merged_record"
        elif merged_record_count == 0:
            reason = "zero_merged_records_unclaimed"
        else:
            reason = "multiple_merged_records"

        result.append(
            {
                "canonical_action_key_candidate": canonical_key,
                "playbook_id": raw_row["playbook_id"],
                "stage_identifier": raw_row["stage_identifier"],
                "raw_action_index": raw_row["raw_action_index"],
                "action_name": raw_row["action_name"],
                "merged_record_count": str(merged_record_count),
                "matched_markdown_row_count": str(matched_markdown_row_count),
                "expansion_or_duplication_reason": reason,
            }
        )
    result.sort(key=lambda r: r["canonical_action_key_candidate"])
    return result


def build_duplicate_candidate_keys(raw_rows: list[dict], action_pool_rows: list[dict]) -> list[dict]:
    results: list[dict] = []

    vid_occurrences: dict[str, list[str]] = {}
    for row in raw_rows:
        vid = row.get("action_vid", "")
        if vid:
            vid_occurrences.setdefault(vid, []).append(row["canonical_action_key_candidate"])
    for vid, keys in vid_occurrences.items():
        if len(keys) > 1:
            keys_sorted = sorted(keys)
            results.append(
                {
                    "candidate_key_type": "raw_action_id_vid",
                    "candidate_key_value": vid,
                    "occurrence_count": str(len(keys_sorted)),
                    "occurrences": ";".join(keys_sorted),
                    "note": "Same raw action_id (vid) reused across multiple structurally distinct raw actions; unsafe as a standalone canonical key.",
                }
            )

    id_occurrences: dict[str, list[str]] = {}
    for row_number, row in enumerate(action_pool_rows, start=1):
        record_id = row.get("action_id", "")
        if record_id:
            id_occurrences.setdefault(record_id, []).append(
                f"row{row_number}:{row.get('playbook_id', '')}/{row.get('stage_id', '')}"
            )
    for record_id, occurrences in id_occurrences.items():
        if len(occurrences) > 1:
            occurrences_sorted = sorted(occurrences)
            results.append(
                {
                    "candidate_key_type": "current_record_id",
                    "candidate_key_value": record_id,
                    "occurrence_count": str(len(occurrences_sorted)),
                    "occurrences": ";".join(occurrences_sorted),
                    "note": "Existing generated action_id column is duplicated across distinct merged records; unsafe as a standalone canonical key.",
                }
            )

    results.sort(key=lambda r: (r["candidate_key_type"], r["candidate_key_value"]))
    return results


def build_unmatched_records(
    matched_markdown_rows: list[dict],
    raw_action_multiplicity_rows: list[dict],
    lineage_rows: list[dict],
) -> list[dict]:
    records: list[dict] = []

    for row in matched_markdown_rows:
        if row["match_status"] != "EXACT_MATCH":
            records.append(
                {
                    "record_category": "markdown_row_no_raw_match",
                    "source_identifier": str(row["source_row_number"]),
                    "playbook_id": row["playbook_reference"],
                    "stage_reference": row["stage_reference"],
                    "action_name": row["action_name"],
                    "detail": row["match_status"],
                }
            )

    for row in raw_action_multiplicity_rows:
        if int(row["merged_record_count"]) == 0:
            records.append(
                {
                    "record_category": "raw_action_no_merged_record",
                    "source_identifier": row["canonical_action_key_candidate"],
                    "playbook_id": row["playbook_id"],
                    "stage_reference": row["stage_identifier"],
                    "action_name": row["action_name"],
                    "detail": row["expansion_or_duplication_reason"],
                }
            )

    for row in lineage_rows:
        if row["source_origin"] == "unknown_origin":
            records.append(
                {
                    "record_category": "merged_record_unknown_origin",
                    "source_identifier": row["current_record_id"] or f"row{row['merged_row_number']}",
                    "playbook_id": row["playbook_id"],
                    "stage_reference": row["stage_id"],
                    "action_name": row["action_name"],
                    "detail": row["multiplicity_reason"],
                }
            )

    records.sort(key=lambda r: (r["record_category"], r["source_identifier"]))
    return records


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
