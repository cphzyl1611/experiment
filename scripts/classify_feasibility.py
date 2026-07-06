from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.pipeline_utils import (  # noqa: E402
    ACTION_POOL_FIELDS,
    FEASIBILITY_FIELDS,
    classify_action,
    count_by,
    load_rules,
    read_csv,
    write_csv,
)


def main() -> int:
    input_path = ROOT / "data" / "parsed" / "experiment_action_pool.csv"
    rules_path = ROOT / "configs" / "feasibility_rules.yaml"
    output_path = ROOT / "data" / "feasibility" / "feasibility_labels.csv"

    rows = read_csv(input_path)
    rules = load_rules(rules_path)
    labeled = []
    for row in rows:
        label = classify_action(row, rules)
        combined = dict(row)
        combined.update(label)
        labeled.append(combined)

    write_csv(output_path, labeled, ACTION_POOL_FIELDS + FEASIBILITY_FIELDS)

    print(f"Classified actions: {len(labeled)}")
    for value, count in sorted(count_by(labeled, "execution_feasibility").items()):
        print(f"{value}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
