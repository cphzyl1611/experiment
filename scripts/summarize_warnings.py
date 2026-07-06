from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.pipeline_utils import (  # noqa: E402
    WARNING_SUMMARY_FIELDS,
    build_warning_summary_markdown,
    read_csv,
    summarize_warning_rows,
    write_csv,
)


def main() -> int:
    warnings_path = ROOT / "data" / "errors" / "action_pool_warnings.csv"
    parse_errors_path = ROOT / "data" / "errors" / "parse_errors.csv"
    report_dir = ROOT / "data" / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)

    warning_rows = read_csv(warnings_path) if warnings_path.exists() else []
    parse_error_rows = read_csv(parse_errors_path) if parse_errors_path.exists() else []
    summary_rows = summarize_warning_rows(warning_rows)

    write_csv(report_dir / "warning_summary.csv", summary_rows, WARNING_SUMMARY_FIELDS)
    (report_dir / "warning_summary.md").write_text(
        build_warning_summary_markdown(summary_rows, parse_error_rows),
        encoding="utf-8",
    )

    print(f"Warning rows: {len(warning_rows)}")
    print(f"Warning types: {len(summary_rows)}")
    print(f"Fatal parse error rows: {len(parse_error_rows)}")
    print("Reports written: data/reports/warning_summary.md, data/reports/warning_summary.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
