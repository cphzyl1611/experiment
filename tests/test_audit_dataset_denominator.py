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


if __name__ == "__main__":
    unittest.main()
