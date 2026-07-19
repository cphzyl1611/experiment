import csv
import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_audit():
    module_path = ROOT / "scripts" / "audit_dataset_denominator.py"
    spec = importlib.util.spec_from_file_location("audit_dataset_denominator", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HashingAndGitTests(unittest.TestCase):
    def test_sha256_file_matches_hashlib(self):
        audit = load_audit()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.txt"
            path.write_text("hello world", encoding="utf-8")
            expected = hashlib.sha256(b"hello world").hexdigest()
            self.assertEqual(audit.sha256_file(path), expected)

    def test_git_commit_returns_current_head(self):
        audit = load_audit()
        expected = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
        self.assertEqual(audit.git_commit(ROOT), expected)


class RawActionInventoryTests(unittest.TestCase):
    def _write_playbook(self, dir_path: Path, filename: str, payload: dict) -> Path:
        path = dir_path / filename
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return path

    def test_build_raw_action_inventory_multi_stage_playbook(self):
        audit = load_audit()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            payload = {
                "vid": "7000001",
                "name": "Fixture Playbook",
                "pipeline": [
                    {
                        "step": 1,
                        "name": "Stage One",
                        "actions": [
                            {"vid": "900001", "uuid": "u1", "name": "Whoami"},
                            {"vid": "900002", "uuid": "u2", "name": "Whoami"},
                        ],
                    },
                    {
                        "step": 2,
                        "name": "Stage Two",
                        "actions": [
                            {"vid": "900003", "uuid": "u3", "name": "Ipconfig"},
                        ],
                    },
                ],
            }
            path = self._write_playbook(tmp_path, "7000001.json", payload)
            rows, issues = audit.build_raw_action_inventory([path], tmp_path)

            self.assertEqual(len(rows), 3)
            self.assertEqual(issues, [])
            self.assertEqual(rows[0]["playbook_id"], "7000001")
            self.assertEqual(rows[0]["stage_identifier"], "S01")
            self.assertEqual(rows[0]["raw_action_index"], "1")
            self.assertEqual(rows[0]["canonical_action_key_candidate"], "7000001::S01::A001")
            self.assertEqual(rows[1]["canonical_action_key_candidate"], "7000001::S01::A002")
            # repeated action name in the same stage stays structurally distinct
            self.assertEqual(rows[0]["action_name"], rows[1]["action_name"])
            self.assertNotEqual(
                rows[0]["canonical_action_key_candidate"], rows[1]["canonical_action_key_candidate"]
            )
            self.assertEqual(rows[2]["stage_identifier"], "S02")
            self.assertEqual(rows[2]["structural_json_path"], "$.pipeline[1].actions[0]")

    def test_build_raw_action_inventory_skips_malformed_action_entries(self):
        audit = load_audit()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            payload = {
                "vid": "7000002",
                "name": "Fixture Playbook",
                "pipeline": [
                    {"step": 1, "name": "Stage One", "actions": [{"vid": "1", "name": "A"}, "not-a-dict"]},
                ],
            }
            path = self._write_playbook(tmp_path, "7000002.json", payload)
            rows, issues = audit.build_raw_action_inventory([path], tmp_path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(issues), 1)
            self.assertIn("7000002.json", issues[0]["playbook_file"])

    def test_load_playbook_payload_raises_on_malformed_json(self):
        audit = load_audit()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.json"
            path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(audit.MalformedInputError):
                audit.load_playbook_payload(path)

    def test_normalize_name_collapses_whitespace_and_case(self):
        audit = load_audit()
        self.assertEqual(
            audit.normalize_name("  Whoami<br>Display  User \n"),
            audit.normalize_name("whoami display user"),
        )


class MarkdownAttributionInventoryTests(unittest.TestCase):
    def test_parse_markdown_attribution_tracks_row_numbers_and_stage(self):
        audit = load_audit()
        text = (
            "## 剧本 7000001：Fixture Playbook\n"
            "\n"
            "### 阶段1：Stage One\n"
            "\n"
            "| 动作 | ATT&CK技术 | 主归因L4代码 | 主归因L4名称 | L1域 | 次弱点标签 | 置信度 | 归因理由 | 阶段逻辑 |\n"
            "|------|-----------|------------|------------|------|----------|------|--------|--------|\n"
            "| Whoami | T1033 | 2.3.2.1 | Name | D2 | — | 高 | reason | Cluster |\n"
        )
        rows = audit.parse_markdown_attribution(text, "docs/交付物1_剧本分类表.md")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["playbook_reference"], "7000001")
        self.assertEqual(rows[0]["stage_reference"], "S01")
        self.assertEqual(rows[0]["action_reference"], "1")
        self.assertEqual(rows[0]["source_row_number"], 7)
        self.assertEqual(rows[0]["action_name"], "Whoami")
        self.assertEqual(rows[0]["attck_technique"], "T1033")
        self.assertEqual(rows[0]["stage_logic"], "Cluster")

    def test_parse_markdown_attribution_two_playbooks_multiple_stages(self):
        audit = load_audit()
        text = (
            "## 剧本 7000001：First\n"
            "### 阶段1：Stage One\n"
            "| 动作 | ATT&CK技术 | 主归因L4代码 | 主归因L4名称 | L1域 | 次弱点标签 | 置信度 | 归因理由 | 阶段逻辑 |\n"
            "|------|-----------|------------|------------|------|----------|------|--------|--------|\n"
            "| Action A | T1001 | 1.1.1.1 | Name | D1 | — | 高 | r | OR |\n"
            "### 阶段2：Stage Two\n"
            "| 动作 | ATT&CK技术 | 主归因L4代码 | 主归因L4名称 | L1域 | 次弱点标签 | 置信度 | 归因理由 | 阶段逻辑 |\n"
            "|------|-----------|------------|------------|------|----------|------|--------|--------|\n"
            "| Action B | T1002 | 1.1.1.2 | Name | D1 | — | 高 | r | AND |\n"
            "## 剧本 7000002：Second\n"
            "### 阶段1：Stage One\n"
            "| 动作 | ATT&CK技术 | 主归因L4代码 | 主归因L4名称 | L1域 | 次弱点标签 | 置信度 | 归因理由 | 阶段逻辑 |\n"
            "|------|-----------|------------|------------|------|----------|------|--------|--------|\n"
            "| Action C | T1003 | 1.1.1.3 | Name | D1 | — | 高 | r | Cluster |\n"
        )
        rows = audit.parse_markdown_attribution(text, "fixture.md")
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["playbook_reference"] for r in rows], ["7000001", "7000001", "7000002"])
        self.assertEqual([r["action_name"] for r in rows], ["Action A", "Action B", "Action C"])

    def test_parse_markdown_attribution_flags_missing_metadata_placeholders(self):
        audit = load_audit()
        text = (
            "## 剧本 7000001：Fixture\n"
            "### 阶段1：Stage\n"
            "| 动作 | ATT&CK技术 | 主归因L4代码 | 主归因L4名称 | L1域 | 次弱点标签 | 置信度 | 归因理由 | 阶段逻辑 |\n"
            "|------|-----------|------------|------------|------|----------|------|--------|--------|\n"
            "| Action A | — | — | — | — | — | 高 | r | — |\n"
        )
        rows = audit.parse_markdown_attribution(text, "fixture.md")
        self.assertEqual(len(rows), 1)
        fields = rows[0]["missing_metadata_fields"].split(";")
        self.assertIn("attck_technique", fields)
        self.assertIn("l4_code", fields)
        self.assertIn("l1_domain", fields)
        self.assertIn("stage_logic", fields)


def _raw_row(playbook_id, stage_identifier, raw_action_index, action_name, **overrides):
    row = {
        "playbook_file": f"{playbook_id}.json",
        "playbook_id": playbook_id,
        "playbook_name": "",
        "stage_index": str(int(stage_identifier[1:])),
        "stage_identifier": stage_identifier,
        "stage_name": "",
        "raw_action_index": str(raw_action_index),
        "raw_action_id": f"v{raw_action_index}",
        "action_vid": f"v{raw_action_index}",
        "action_uuid": f"u{raw_action_index}",
        "action_name": action_name,
        "structural_json_path": "$.pipeline[0].actions[0]",
        "canonical_action_key_candidate": f"{playbook_id}::{stage_identifier}::A{raw_action_index:03d}",
    }
    row.update(overrides)
    return row


def _md_row(playbook_id, stage_identifier, action_reference, action_name, **overrides):
    row = {
        "source_row_number": 1,
        "playbook_reference": playbook_id,
        "stage_reference": stage_identifier,
        "action_reference": str(action_reference),
        "action_name": action_name,
        "attck_technique": "T1000",
        "l4_code": "1.1.1.1",
        "l4_name": "name",
        "l1_domain": "D1",
        "secondary_tags": "—",
        "confidence": "高",
        "attribution_reason": "r",
        "stage_logic": "OR",
        "match_status": "",
        "matched_raw_canonical_key": "",
        "missing_metadata_fields": "",
        "source_file": "fixture.md",
    }
    row.update(overrides)
    return row


class MatchMarkdownRowsTests(unittest.TestCase):
    def test_exact_match_within_stage(self):
        audit = load_audit()
        raw_rows = [_raw_row("7000001", "S01", 1, "Whoami")]
        md_rows = [_md_row("7000001", "S01", 1, "Whoami")]
        result = audit.match_markdown_rows(md_rows, raw_rows)
        self.assertEqual(result[0]["match_status"], "EXACT_MATCH")
        self.assertEqual(result[0]["matched_raw_canonical_key"], "7000001::S01::A001")

    def test_no_exact_match_in_stage(self):
        audit = load_audit()
        raw_rows = [_raw_row("7000001", "S01", 1, "Different Name")]
        md_rows = [_md_row("7000001", "S01", 1, "Whoami")]
        result = audit.match_markdown_rows(md_rows, raw_rows)
        self.assertEqual(result[0]["match_status"], "NO_EXACT_NAME_MATCH_IN_STAGE")
        self.assertEqual(result[0]["matched_raw_canonical_key"], "")

    def test_stage_not_found_in_playbook(self):
        audit = load_audit()
        raw_rows = [_raw_row("7000001", "S01", 1, "Whoami")]
        md_rows = [_md_row("7000001", "S02", 1, "Whoami")]
        result = audit.match_markdown_rows(md_rows, raw_rows)
        self.assertEqual(result[0]["match_status"], "STAGE_NOT_FOUND_IN_PLAYBOOK")

    def test_playbook_not_found(self):
        audit = load_audit()
        raw_rows = [_raw_row("7000001", "S01", 1, "Whoami")]
        md_rows = [_md_row("9999999", "S01", 1, "Whoami")]
        result = audit.match_markdown_rows(md_rows, raw_rows)
        self.assertEqual(result[0]["match_status"], "PLAYBOOK_NOT_FOUND")


def _pool_row(playbook_id, stage_id, action_id, action_name, source_file, **overrides):
    row = {
        "playbook_id": playbook_id,
        "stage_id": stage_id,
        "action_id": action_id,
        "action_name": action_name,
        "source_file": source_file,
    }
    row.update(overrides)
    return row


class MergedRecordOriginTests(unittest.TestCase):
    def test_classify_merged_record_origin(self):
        audit = load_audit()
        self.assertEqual(
            audit.classify_merged_record_origin("docs/交付物1_剧本分类表.md; APT数据集/playbooks/x.json"),
            "markdown_and_json_matched",
        )
        self.assertEqual(audit.classify_merged_record_origin("docs/交付物1_剧本分类表.md"), "markdown_only_unmatched")
        self.assertEqual(audit.classify_merged_record_origin("APT数据集/playbooks/x.json"), "json_only_unmatched")
        self.assertEqual(audit.classify_merged_record_origin(""), "unknown_origin")


class MergedRecordLineageTests(unittest.TestCase):
    def test_raw_action_matched_by_two_merged_records_is_flagged(self):
        audit = load_audit()
        raw_rows = [_raw_row("7000001", "S01", 1, "Whoami")]
        raw_index = audit.build_raw_name_index(raw_rows)
        md_index = audit.build_markdown_name_index([])

        pool_rows = [
            _pool_row("7000001", "S01", "A1", "Whoami", "docs/交付物1_剧本分类表.md; x.json"),
            _pool_row("7000001", "S01", "A2", "Whoami", "docs/交付物1_剧本分类表.md; x.json"),
        ]
        lineage = audit.build_merged_record_lineage(pool_rows, raw_index, md_index)
        self.assertEqual(len(lineage), 2)
        self.assertEqual(lineage[0]["matched_raw_cardinality"], "1")
        multiplicity = audit.build_raw_action_multiplicity(raw_rows, lineage, md_index)
        self.assertEqual(len(multiplicity), 1)
        self.assertEqual(multiplicity[0]["merged_record_count"], "2")
        self.assertEqual(multiplicity[0]["expansion_or_duplication_reason"], "multiple_merged_records")

    def test_json_only_lineage_row_origin(self):
        audit = load_audit()
        raw_rows = [_raw_row("7000001", "S01", 1, "Ipconfig")]
        raw_index = audit.build_raw_name_index(raw_rows)
        md_index = audit.build_markdown_name_index([])
        pool_rows = [_pool_row("7000001", "S01", "v1", "Ipconfig", "APT数据集/playbooks/7000001.json")]
        lineage = audit.build_merged_record_lineage(pool_rows, raw_index, md_index)
        self.assertEqual(lineage[0]["source_origin"], "json_only_unmatched")
        self.assertEqual(lineage[0]["matched_raw_cardinality"], "1")


class DuplicateCandidateKeyTests(unittest.TestCase):
    def test_duplicate_vid_across_playbooks_detected(self):
        audit = load_audit()
        raw_rows = [
            _raw_row("7000001", "S01", 1, "Whoami", action_vid="shared-vid"),
            _raw_row("7000002", "S01", 1, "Whoami", action_vid="shared-vid"),
        ]
        pool_rows = []
        duplicates = audit.build_duplicate_candidate_keys(raw_rows, pool_rows)
        vid_dups = [d for d in duplicates if d["candidate_key_type"] == "raw_action_id_vid"]
        self.assertEqual(len(vid_dups), 1)
        self.assertEqual(vid_dups[0]["candidate_key_value"], "shared-vid")
        self.assertEqual(vid_dups[0]["occurrence_count"], "2")


class UnmatchedRecordsTests(unittest.TestCase):
    def test_unmatched_markdown_row_is_reported(self):
        audit = load_audit()
        raw_rows = [_raw_row("7000001", "S01", 1, "Something Else")]
        md_rows = [_md_row("7000001", "S01", 1, "Whoami")]
        matched_md = audit.match_markdown_rows(md_rows, raw_rows)
        raw_index = audit.build_raw_name_index(raw_rows)
        md_index = audit.build_markdown_name_index(matched_md)
        lineage = audit.build_merged_record_lineage([], raw_index, md_index)
        multiplicity = audit.build_raw_action_multiplicity(raw_rows, lineage, md_index)

        unmatched = audit.build_unmatched_records(matched_md, multiplicity, lineage)
        categories = {row["record_category"] for row in unmatched}
        self.assertIn("markdown_row_no_raw_match", categories)
        self.assertIn("raw_action_no_merged_record", categories)


def _build_fixture_repo(root: Path, *, break_playbook_json: bool = False) -> None:
    playbooks_dir = root / "APT数据集" / "playbooks"
    playbooks_dir.mkdir(parents=True)
    docs_dir = root / "docs"
    docs_dir.mkdir(parents=True)
    (root / "data" / "parsed").mkdir(parents=True)
    (root / "data" / "feasibility").mkdir(parents=True)
    (root / "data" / "run_plans").mkdir(parents=True)

    playbook_payload = {
        "vid": "7000001",
        "name": "Fixture Playbook",
        "pipeline": [
            {
                "step": 1,
                "name": "Stage One",
                "actions": [
                    {"vid": "900001", "uuid": "u1", "name": "Whoami"},
                    {"vid": "900002", "uuid": "u2", "name": "Ipconfig"},
                ],
            }
        ],
    }
    playbook_path = playbooks_dir / "7000001.json"
    if break_playbook_json:
        playbook_path.write_text("{not valid json", encoding="utf-8")
    else:
        playbook_path.write_text(json.dumps(playbook_payload, ensure_ascii=False), encoding="utf-8")

    markdown_text = (
        "## 剧本 7000001：Fixture Playbook\n"
        "### 阶段1：Stage One\n"
        "| 动作 | ATT&CK技术 | 主归因L4代码 | 主归因L4名称 | L1域 | 次弱点标签 | 置信度 | 归因理由 | 阶段逻辑 |\n"
        "|------|-----------|------------|------------|------|----------|------|--------|--------|\n"
        "| Whoami | T1033 | 2.3.2.1 | Name | D2 | — | 高 | reason | Cluster |\n"
    )
    (docs_dir / "交付物1_剧本分类表.md").write_text(markdown_text, encoding="utf-8")

    action_pool_fields = ["playbook_id", "stage_id", "action_id", "action_name", "source_file"]
    action_pool_rows = [
        {
            "playbook_id": "7000001",
            "stage_id": "S01",
            "action_id": "900001",
            "action_name": "Whoami",
            "source_file": "docs/交付物1_剧本分类表.md; APT数据集/playbooks/7000001.json",
        },
        {
            "playbook_id": "7000001",
            "stage_id": "S01",
            "action_id": "900002",
            "action_name": "Ipconfig",
            "source_file": "APT数据集/playbooks/7000001.json",
        },
    ]
    with (root / "data" / "parsed" / "experiment_action_pool.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=action_pool_fields)
        writer.writeheader()
        writer.writerows(action_pool_rows)

    for rel_path in ("data/feasibility/feasibility_labels.csv", "data/run_plans/run_plan.csv"):
        with (root / rel_path).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=action_pool_fields)
            writer.writeheader()
            writer.writerows(action_pool_rows)


class WriteCsvRowsTests(unittest.TestCase):
    def test_write_csv_rows_uses_plain_utf8_no_bom(self):
        audit = load_audit()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.csv"
            audit.write_csv_rows(path, [{"a": "1", "b": "主机"}], ["a", "b"])
            raw_bytes = path.read_bytes()
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertIn("主机".encode("utf-8"), raw_bytes)


class MainOrchestrationTests(unittest.TestCase):
    def _args(self, tmp_path: Path, output_dir: Path) -> list[str]:
        return [
            "--repo-root",
            str(tmp_path),
            "--output-dir",
            str(output_dir),
        ]

    def test_main_fails_fast_on_malformed_playbook_json_without_writing_outputs(self):
        audit = load_audit()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _build_fixture_repo(tmp_path, break_playbook_json=True)
            output_dir = tmp_path / "audit_out"
            rc = audit.main(self._args(tmp_path, output_dir))
            self.assertNotEqual(rc, 0)
            self.assertFalse(output_dir.exists() and any(output_dir.iterdir()))

    def test_main_succeeds_and_is_deterministic_across_two_runs(self):
        audit = load_audit()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _build_fixture_repo(tmp_path)
            out1 = tmp_path / "out1"
            out2 = tmp_path / "out2"
            rc1 = audit.main(self._args(tmp_path, out1))
            rc2 = audit.main(self._args(tmp_path, out2))
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            files1 = sorted(p.name for p in out1.iterdir())
            files2 = sorted(p.name for p in out2.iterdir())
            self.assertEqual(files1, files2)
            for name in files1:
                self.assertEqual(
                    audit.sha256_file(out1 / name),
                    audit.sha256_file(out2 / name),
                    msg=f"{name} differs between runs",
                )

            reconciliation = json.loads((out1 / "count_reconciliation.json").read_text(encoding="utf-8"))
            self.assertEqual(reconciliation["raw_json_action_count"], 2)
            self.assertEqual(reconciliation["markdown_attribution_row_count"], 1)
            self.assertEqual(reconciliation["merged_record_count"], 2)
            self.assertEqual(reconciliation["json_only_unmatched_count"], 1)


class IntegrationRealRepoTests(unittest.TestCase):
    def test_audit_against_real_repository_reproduces_known_counts(self):
        audit = load_audit()

        watched_files = [
            ROOT / "docs" / "交付物1_剧本分类表.md",
            ROOT / "data" / "parsed" / "experiment_action_pool.csv",
            ROOT / "APT数据集" / "playbooks" / "6000002.json",
        ]
        hashes_before = [audit.sha256_file(p) for p in watched_files]

        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp) / "s0_integration"
            rc = audit.main(["--repo-root", str(ROOT), "--output-dir", str(output_dir)])
            self.assertEqual(rc, 0)

            reconciliation = json.loads((output_dir / "count_reconciliation.json").read_text(encoding="utf-8"))

            self.assertEqual(reconciliation["raw_playbook_count"], 53)
            self.assertEqual(reconciliation["raw_json_action_count"], 1796)
            self.assertEqual(reconciliation["markdown_attribution_row_count"], 1758)
            self.assertEqual(reconciliation["merged_record_count"], 2375)
            self.assertTrue(reconciliation["reproduced_1758"])
            self.assertTrue(reconciliation["reproduced_2375"])

            self.assertEqual(
                reconciliation["merged_record_count"],
                reconciliation["markdown_attribution_row_count"]
                + reconciliation["json_only_unmatched_count"],
            )

        hashes_after = [audit.sha256_file(p) for p in watched_files]
        self.assertEqual(hashes_before, hashes_after)


if __name__ == "__main__":
    unittest.main()
