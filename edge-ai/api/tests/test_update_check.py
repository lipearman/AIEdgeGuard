"""The daily check's backup warning (edge-guard/scanners/update_check.py)."""

import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "edge-guard/scanners"))

import update_check  # noqa: E402

AT = datetime(2026, 12, 30, 0, 20, tzinfo=UTC)


class BackupWarning(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for folder in update_check.BACKUPS:
            self.backup(folder, 5)

    def backup(self, folder, hours, after=""):
        stamp = (AT - timedelta(hours=hours)).strftime("%Y%m%d-%H%M%S")
        daily = self.root / folder / "daily"
        (daily / stamp).mkdir(parents=True, exist_ok=True)
        (daily / stamp / "db.dump").write_text("x")
        (daily / "last-success").write_text(f"{stamp}  files=1  bytes=1\n")
        (daily / "backup.log").write_text(f"[t] start {stamp}\n[t] ok {stamp}: files=4\n{after}")
        return daily

    def check(self):
        return update_check.backups(self.root, AT)

    def test_all_fresh(self):
        item = self.check()
        self.assertEqual((item["state"], item["note"]), ("ok", ""))
        self.assertIn("6 จาก 6", item["current"])

    def test_missed_day(self):
        self.backup("n8n", 29)
        item = self.check()
        self.assertEqual((item["state"], item["note"]), ("update", "n8n: ขาดการสำรอง ชุดล่าสุดอายุ 29 ชม."))

    def test_failed_run_is_reported_before_a_day_passes(self):
        self.backup("coolify", 5, "[t] start b\n[t] FAILED b: container coolify-db is not running\n")
        self.assertIn("Coolify: สำรองล้มเหลว", self.check()["note"])

    def test_success_after_a_failure_clears_it(self):
        self.backup("coolify", 5, "[t] FAILED b: x\n[t] ok c: files=4\n  removed old backup /x\n[t] start d\n")
        self.assertEqual(self.check()["state"], "ok")

    def test_never_ran_and_deleted_copy(self):
        (self.root / "erpnext/daily/last-success").unlink()
        next((self.root / "botpress/daily").glob("2*/db.dump")).unlink()
        note = self.check()["note"]
        self.assertIn("ERPNext: ไม่พบชุดที่สำเร็จ", note)
        self.assertIn("Botpress: ไฟล์ของชุดล่าสุดไม่ครบ", note)


if __name__ == "__main__":
    unittest.main()
