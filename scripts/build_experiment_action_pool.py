from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.pipeline_utils import (  # noqa: E402
    ACTION_POOL_FIELDS,
    build_attribution_index,
    merge_markdown_with_json_rows,
    parse_delivery1_markdown,
    parse_playbook_json,
    write_csv,
)


def relative(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def find_delivery1() -> Path | None:
    preferred = ROOT / "docs" / "交付物1_剧本分类表.md"
    if preferred.exists():
        return preferred
    keywords = ("交付物1", "剧本分类")
    for path in ROOT.rglob("*.md"):
        name = path.name
        if any(keyword in name for keyword in keywords):
            return path
    return None


def load_delivery1_rows(parse_errors: list[dict[str, str]]) -> list[dict[str, str]]:
    path = find_delivery1()
    if path is None:
        return []
    try:
        text = path.read_text(encoding="utf-8")
        return parse_delivery1_markdown(text, relative(path))
    except Exception as exc:  # noqa: BLE001
        parse_errors.append({"source_file": relative(path), "error": str(exc)})
        return []


def load_json_rows(attribution_index: dict, parse_errors: list[dict[str, str]]) -> list[dict[str, str]]:
    playbook_dir = ROOT / "APT数据集" / "playbooks"
    rows: list[dict[str, str]] = []
    if not playbook_dir.exists():
        parse_errors.append({"source_file": relative(playbook_dir), "error": "APT数据集/playbooks directory not found"})
        return rows

    for path in sorted(playbook_dir.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            rows.extend(parse_playbook_json(payload, relative(path), attribution_index))
        except Exception as exc:  # noqa: BLE001
            parse_errors.append({"source_file": relative(path), "error": str(exc)})
    return rows


def main() -> int:
    parse_errors: list[dict[str, str]] = []
    markdown_rows = load_delivery1_rows(parse_errors)
    attribution_index = build_attribution_index(markdown_rows)
    json_rows = load_json_rows(attribution_index, parse_errors)

    if markdown_rows:
        rows, warnings = merge_markdown_with_json_rows(markdown_rows, json_rows)
    else:
        rows = json_rows
        warnings = [
            {
                "playbook_id": "UNKNOWN",
                "action_id": "UNKNOWN",
                "action_name": "UNKNOWN",
                "warning": "交付物1 could not be parsed; fell back to APT数据集/playbooks/*.json. L1/L4/control-point fields may be UNKNOWN.",
            }
        ]

    rows = sorted(rows, key=lambda row: (row["playbook_id"], int(row["stage_order"]) if row["stage_order"].isdigit() else 9999, int(row["action_order"]) if row["action_order"].isdigit() else 9999, row["action_name"]))

    write_csv(ROOT / "data" / "parsed" / "experiment_action_pool.csv", rows, ACTION_POOL_FIELDS)
    write_csv(ROOT / "data" / "errors" / "action_pool_warnings.csv", warnings, ["playbook_id", "action_id", "action_name", "warning"])
    write_csv(ROOT / "data" / "errors" / "parse_errors.csv", parse_errors, ["source_file", "error"])

    print(f"Parsed playbooks: {len({row['playbook_id'] for row in rows})}")
    print(f"Parsed actions: {len(rows)}")
    print(f"Warnings: {len(warnings)}")
    print(f"Parse errors: {len(parse_errors)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
