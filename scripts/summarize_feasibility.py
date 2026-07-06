from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.pipeline_utils import (  # noqa: E402
    build_environment_requirements,
    build_feasibility_summary_markdown,
    read_csv,
    summary_csv_rows,
    write_csv,
)


def main() -> int:
    input_path = ROOT / "data" / "feasibility" / "feasibility_labels.csv"
    rows = read_csv(input_path)

    report_dir = ROOT / "data" / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "feasibility_summary.md").write_text(build_feasibility_summary_markdown(rows), encoding="utf-8")
    write_csv(report_dir / "feasibility_summary.csv", summary_csv_rows(rows), ["category", "value", "action_count"])
    write_csv(
        report_dir / "environment_requirements.csv",
        build_environment_requirements(rows),
        ["required_environment", "action_count", "playbook_count", "representative_actions", "recommended_vm_or_service", "priority"],
    )

    print(f"Summarized actions: {len(rows)}")
    print("Reports written: data/reports/feasibility_summary.md, data/reports/feasibility_summary.csv, data/reports/environment_requirements.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
