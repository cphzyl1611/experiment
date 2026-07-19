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


if __name__ == "__main__":
    unittest.main()
