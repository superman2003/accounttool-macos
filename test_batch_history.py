import tempfile
import unittest
from pathlib import Path

from batch_history import BatchHistory, batch_counts
from protocol_common import OperationError


class BatchHistoryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.history = BatchHistory(self.root)
        self.tasks = [
            {"account": {"email": f"old{number}@example.com", "password": "private-password", "totp_secret": "private-secret"},
             "target": {"email": f"new{number}@example.com", "code_api": "https://mail.example/private-api"}}
            for number in range(3)
        ]

    def states(self, *statuses):
        return [{"status": status, "detail": "task status"} for status in statuses]

    def test_counts_include_latest_success_failures_and_pending(self):
        counts = batch_counts(self.states("success", "partial", "uncertain", "blocked", "failed", "pending", "running", "cooldown"))
        self.assertEqual(counts, {"total": 8, "success": 1, "failed": 4, "pending": 1, "running": 1, "cooldown": 1})

    def test_time_named_batch_persists_results_and_excludes_input_secrets(self):
        states = self.states("success", "failed", "pending")
        states[0]["result"] = "new0@example.com-password-newsecret"
        batch = self.history.create(self.tasks, states)
        self.assertRegex(batch["name"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
        saved = (self.history.directory / (batch["id"] + ".json")).read_text(encoding="utf-8")
        for secret in ("private-password", "private-secret", "private-api"):
            self.assertNotIn(secret, saved)
        self.assertEqual(self.history.batches()[0]["rows"][0]["result"], "new0@example.com----password----newsecret")

    def test_retry_success_replaces_failure_in_original_batch(self):
        batch = self.history.create(self.tasks, self.states("success", "failed", "blocked"))
        saved = self.history.save(batch, [self.tasks[1]], self.states("success"))
        self.assertEqual(saved["id"], batch["id"])
        self.assertEqual(saved["counts"]["total"], 3)
        self.assertEqual(saved["counts"]["success"], 2)
        self.assertEqual(saved["counts"]["failed"], 1)
        self.assertEqual(saved["rows"][0]["status"], "success")
        self.assertEqual(len(self.history.batches()), 1)

    def test_existing_export_supplies_result_for_completed_recovery(self):
        (self.root / "success.txt").write_text("new1@example.com-old-password-SECRET\n", encoding="utf-8")
        batch = self.history.create(self.tasks, self.states("failed", "success", "pending"))
        self.assertEqual(batch["rows"][1]["result"], "new1@example.com----old-password----SECRET")
        self.assertIsNone(batch["rows"][0]["result"])

    def test_new_batches_have_distinct_ids(self):
        first = self.history.create(self.tasks, self.states("pending", "pending", "pending"))
        second = self.history.create(self.tasks, self.states("pending", "pending", "pending"))
        self.assertNotEqual(first["id"], second["id"])

    def test_invalid_batch_records_report_failure(self):
        self.history.directory.mkdir()
        (self.history.directory / "broken.json").write_text('{"rows": []}', encoding="utf-8")
        with self.assertRaises(OperationError):
            self.history.batches()


if __name__ == "__main__":
    unittest.main()
