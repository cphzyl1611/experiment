import csv
import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_utils():
    module_path = ROOT / "scripts" / "pipeline_utils.py"
    spec = importlib.util.spec_from_file_location("pipeline_utils", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PipelineUtilsTests(unittest.TestCase):
    def test_parse_delivery1_markdown_keeps_stage_logic_and_attribution(self):
        utils = load_utils()
        text = """
## 剧本 6000002：APT32（OceanLotus）2021年攻击活动

**剧本描述**：模拟OceanLotus APT32组织2021年攻击活动。

### 阶段2：C2通信与主机信息收集

| 动作 | ATT&CK技术 | 主归因L4代码 | 主归因L4名称 | L1域 | 次弱点标签 | 置信度 | 归因理由 | 阶段逻辑 |
|------|-----------|------------|------------|------|----------|------|--------|--------|
| whoami - display current user | T1033 | 2.3.2.1 | 普通用户可读取补丁状态 | D2 | — | 中 | 系统侦察命令 | Cluster |
"""

        rows = utils.parse_delivery1_markdown(text, "docs/交付物1_剧本分类表.md")

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["playbook_id"], "6000002")
        self.assertEqual(row["playbook_name"], "APT32（OceanLotus）2021年攻击活动")
        self.assertEqual(row["stage_id"], "S02")
        self.assertEqual(row["action_id"], "6000002-S02-A001")
        self.assertEqual(row["action_name"], "whoami - display current user")
        self.assertEqual(row["attck_technique"], "T1033")
        self.assertEqual(row["l1_domain"], "D2")
        self.assertEqual(row["stage_logic"], "Cluster")

    def test_parse_playbook_json_uses_markdown_attribution_when_available(self):
        utils = load_utils()
        payload = {
            "vid": "6000002",
            "name": "APT32 playbook",
            "pipeline": [
                {
                    "step": 2,
                    "name": "C2通信与主机信息收集",
                    "actions": [
                        {
                            "vid": "887001",
                            "order": 0,
                            "name": "whoami - display current user",
                            "desc": "display current user",
                            "action_type": "host_cli",
                            "os": "windows",
                        }
                    ],
                }
            ],
        }
        attribution = {
            ("6000002", "whoami - display current user"): {
                "l1_domain": "D2",
                "l4_code": "2.3.2.1",
                "l4_name": "普通用户可读取补丁状态",
                "attck_technique": "T1033",
                "confidence": "中",
                "attribution_reason": "系统侦察命令",
                "stage_logic": "Cluster",
            }
        }

        rows = utils.parse_playbook_json(payload, "APT数据集/playbooks/6000002.json", attribution)

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["action_id"], "887001")
        self.assertEqual(row["action_order"], "1")
        self.assertEqual(row["action_description"], "display current user")
        self.assertEqual(row["l4_code"], "2.3.2.1")
        self.assertEqual(row["stage_logic"], "Cluster")

    def test_classify_action_applies_safety_rules_in_priority_order(self):
        utils = load_utils()

        safe = utils.classify_action(
            {"action_name": "whoami - display current user", "action_description": "", "attck_tactic": "", "action_type": "host_cli", "os": "windows"},
            utils.default_rules(),
        )
        self.assertEqual(safe["execution_feasibility"], "EXECUTABLE_SAFE")
        self.assertEqual(safe["required_environment"], "BASE_3VM")
        self.assertEqual(safe["runner_adapter"], "discovery_benign")

        unsafe = utils.classify_action(
            {"action_name": "LSASS dump via Procdump", "action_description": "dump lsass memory", "attck_tactic": "", "action_type": "host_cli", "os": "windows"},
            utils.default_rules(),
        )
        self.assertEqual(unsafe["execution_feasibility"], "UNSAFE")
        self.assertEqual(unsafe["safety_class"], "UNSAFE_CREDENTIAL_THEFT")
        self.assertEqual(unsafe["runner_adapter"], "manual_review")

        ad = utils.classify_action(
            {"action_name": "List Domain Controllers Using nltest", "action_description": "domain controller enumeration", "attck_tactic": "", "action_type": "host_cli", "os": "windows"},
            utils.default_rules(),
        )
        self.assertEqual(ad["execution_feasibility"], "EXECUTABLE_WITH_AD")
        self.assertEqual(ad["required_environment"], "AD_LAB")

    def test_run_plan_flags_phase_and_manual_review(self):
        utils = load_utils()

        phase1 = utils.build_run_plan_row(
            {
                "playbook_id": "6000002",
                "playbook_name": "APT32",
                "stage_id": "S02",
                "action_id": "A1",
                "action_order": "1",
                "action_name": "whoami",
                "execution_feasibility": "EXECUTABLE_SAFE",
                "required_environment": "BASE_3VM",
                "safety_class": "SAFE_BENIGN",
                "runner_adapter": "discovery_benign",
            }
        )
        self.assertEqual(phase1["should_execute_in_phase1"], "yes")
        self.assertEqual(phase1["manual_review_required"], "no")
        self.assertEqual(phase1["skip_reason"], "")

        unsafe = utils.build_run_plan_row(
            {
                "playbook_id": "6000002",
                "playbook_name": "APT32",
                "stage_id": "S05",
                "action_id": "A2",
                "action_order": "2",
                "action_name": "Mimikatz credential dump",
                "execution_feasibility": "UNSAFE",
                "required_environment": "UNKNOWN",
                "safety_class": "UNSAFE_CREDENTIAL_THEFT",
                "runner_adapter": "manual_review",
            }
        )
        self.assertEqual(unsafe["manual_review_required"], "yes")
        self.assertEqual(unsafe["skip_reason"], "unsafe_credential_theft")

    def test_write_csv_round_trips_utf8_rows(self):
        utils = load_utils()
        rows = [{"playbook_id": "6000002", "action_name": "主机信息收集"}]
        path = ROOT / "data" / "errors" / "test_rows.csv"

        try:
            utils.write_csv(path, rows, ["playbook_id", "action_name"])

            with path.open("r", encoding="utf-8-sig", newline="") as handle:
                loaded = list(csv.DictReader(handle))
            self.assertEqual(loaded, rows)
        finally:
            path.unlink(missing_ok=True)

    def test_warning_summary_groups_name_mismatch_and_parse_error_note(self):
        utils = load_utils()
        warnings = [
            {
                "playbook_id": "6000002",
                "action_id": "6000002-S02-A003",
                "action_name": "net localgroup - user discovery",
                "warning": "No matching JSON action found; action_type/os/description may remain UNKNOWN.",
            },
            {
                "playbook_id": "6000003",
                "action_id": "6000003-S02-A001",
                "action_name": "DarkGate RAT download",
                "warning": "No matching JSON action found; action_type/os/description may remain UNKNOWN.",
            },
            {
                "playbook_id": "6000004",
                "action_id": "887001",
                "action_name": "Some JSON-only action",
                "warning": "Missing fields: l1_domain, l4_code, l4_name",
            },
        ]

        summary = utils.summarize_warning_rows(warnings)

        self.assertEqual(summary[0]["warning_type"], "markdown_json_name_mismatch")
        self.assertEqual(summary[0]["count"], "2")
        self.assertEqual(summary[0]["affected_playbook_count"], "2")
        self.assertIn("net localgroup", summary[0]["representative_actions"])
        self.assertIn("not a fatal parse failure", summary[0]["likely_reason"])
        self.assertIn("mapping override", summary[0]["suggested_fix"])
        self.assertEqual(summary[1]["warning_type"], "missing_attribution_fields")

        markdown = utils.build_warning_summary_markdown(summary, parse_error_rows=[])
        self.assertIn("No fatal parse errors were recorded.", markdown)
        self.assertIn("Markdown 人工归因动作与 JSON 原始动作名称不完全匹配", markdown)


if __name__ == "__main__":
    unittest.main()
