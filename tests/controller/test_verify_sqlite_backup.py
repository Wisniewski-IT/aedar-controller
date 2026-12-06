from __future__ import annotations

import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "roles" / "wit.einring_canary" / "files" / "verify_sqlite_backup.py"
spec = importlib.util.spec_from_file_location("verify_sqlite_backup", SCRIPT)
verify_sqlite_backup = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(verify_sqlite_backup)


class VerifySqliteBackupTest(unittest.TestCase):
    def run_verifier(self, root: Path) -> int:
        import sys
        from unittest import mock

        with mock.patch.object(sys, "argv", ["verify_sqlite_backup.py", str(root)]):
            return verify_sqlite_backup.main()

    def test_valid_sqlite_backup_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            connection = sqlite3.connect(root / "einring.db")
            connection.execute("create table example (id integer primary key)")
            connection.commit()
            connection.close()
            self.assertEqual(self.run_verifier(root), 0)

    def test_backup_without_sqlite_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            self.assertEqual(self.run_verifier(Path(name)), 1)

    def test_corrupt_sqlite_backup_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "einring.db").write_bytes(b"SQLite format 3\x00" + b"corrupt" * 64)
            self.assertEqual(self.run_verifier(root), 1)


if __name__ == "__main__":
    unittest.main()
