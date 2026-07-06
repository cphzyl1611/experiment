from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.pipeline_utils import (  # noqa: E402
    RUN_PLAN_FIELDS,
    build_run_plan_row,
    build_run_plan_summary_markdown,
    read_csv,
    write_csv,
)


def main() -> int:
    input_path = ROOT / "data" / "feasibility" / "feasibility_labels.csv"
    output_dir = ROOT / "data" / "run_plans"
    output_dir.mkdir(parents=True, exist_ok=True)

    labels = read_csv(input_path)
    plan_rows = [build_run_plan_row(row) for row in labels]

    write_csv(output_dir / "run_plan.csv", plan_rows, RUN_PLAN_FIELDS)
    (output_dir / "run_plan_summary.md").write_text(build_run_plan_summary_markdown(plan_rows), encoding="utf-8")

    print(f"Run-plan rows: {len(plan_rows)}")
    print(f"Phase 1 rows: {sum(1 for row in plan_rows if row['should_execute_in_phase1'] == 'yes')}")
    print(f"Phase 2 rows: {sum(1 for row in plan_rows if row['should_execute_in_phase2'] == 'yes')}")
    print(f"Phase 3 rows: {sum(1 for row in plan_rows if row['should_execute_in_phase3'] == 'yes')}")
    print(f"Manual review rows: {sum(1 for row in plan_rows if row['manual_review_required'] == 'yes')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
