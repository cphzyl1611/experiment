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
