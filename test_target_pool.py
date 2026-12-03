import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from batch_import import parse_account_list, parse_target_list
from protocol_common import OperationError, timestamp
from target_pool import TargetPool


SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class TargetPoolTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.pool = TargetPool(self.root)
        self.targets = parse_target_list("\n".join(
            f"new{number}@example.com----https://mail.example/code?uid={number}" for number in range(6)
        ))
        self.pool.import_targets(self.targets)

    def accounts(self, count=2, prefix="old"):
        return parse_account_list("\n".join(
            f"{prefix}{number}@example.com----password----{SECRET}" for number in range(count)
        ))

    def test_random_selection_samples_only_required_number_without_replacement(self):
        with patch("target_pool.secrets.SystemRandom.sample", side_effect=lambda rows, count: list(reversed(rows))[:count]) as sample:
            tasks = self.pool.plan(self.accounts())
        self.assertEqual(len(tasks), 2)
        self.assertEqual(sample.call_args.args[1], 2)
        self.assertEqual([task["target"]["email"] for task in tasks], ["new5@example.com", "new4@example.com"])
        self.assertTrue(all(item["status"] == "available" for item in self.pool.entries().values()))

    def test_used_and_linked_statuses_survive_reimport_and_restart(self):
        for index, outcome in enumerate((
            {"ok": True},
            {"ok": False, "status": "blocked", "email_changed": False, "target_linked": True, "reason": "Email already linked to another account"},
        )):
            self.pool.reserve(f"old{index}@example.com", self.targets[index])
            self.pool.finish(f"old{index}@example.com", self.targets[index], outcome)
        restarted = TargetPool(self.root)
        restarted.import_targets(self.targets)
        entries = restarted.entries()
        self.assertEqual(entries["new0@example.com"]["status"], "used")
        self.assertEqual(entries["new1@example.com"]["status"], "linked")
        tasks = restarted.plan(self.accounts(4, "another"))
        self.assertEqual({task["target"]["email"] for task in tasks}, {f"new{number}@example.com" for number in range(2, 6)})
        self.assertEqual(restarted.plan(self.accounts(1))[0]["completed"], True)

    def test_interrupted_allocation_resumes_for_same_account_and_is_excluded_for_other_accounts(self):
        self.pool.reserve("old0@example.com", self.targets[0])
        restarted = TargetPool(self.root)
        self.assertEqual(restarted.plan(self.accounts(1))[0]["target"]["email"], "new0@example.com")
        others = restarted.plan(self.accounts(5, "other"))
        self.assertNotIn("new0@example.com", {task["target"]["email"] for task in others})
        with self.assertRaises(OperationError):
            restarted.reserve("other@example.com", self.targets[0])

    def test_partial_and_uncertain_jobs_keep_original_destination_for_recovery(self):
        for index, email_changed in enumerate((True, None, False)):
            account = f"old{index}@example.com"
            self.pool.reserve(account, self.targets[index])
            self.pool.finish(account, self.targets[index], {
                "ok": False, "status": "partial" if email_changed is True else "failed",
                "email_changed": email_changed, "reason": "operation interrupted",
            })
        entries = self.pool.entries()
        self.assertEqual([entries[f"new{number}@example.com"]["status"] for number in range(3)], ["used", "uncertain", "attempted"])
        tasks = self.pool.plan(self.accounts(3))
        self.assertEqual([task["target"]["email"] for task in tasks], [f"new{number}@example.com" for number in range(3)])
        self.assertFalse(any(task["completed"] for task in tasks))

    def test_linked_destination_is_replaced_on_next_draw_for_same_original_account(self):
        self.pool.reserve("old0@example.com", self.targets[0])
        self.pool.finish("old0@example.com", self.targets[0], {
            "ok": False, "status": "blocked", "target_linked": True,
            "email_changed": None, "reason": "Email already linked to another account",
        })
        task = self.pool.plan(self.accounts(1))[0]
        self.assertNotEqual(task["target"]["email"], "new0@example.com")

    def test_mailbox_602_is_quarantined_and_replaced_after_reimport(self):
        old_target, uncertain_target = self.targets[:2]
        accounts = self.accounts()
        reason = "接码 API 返回错误。Account is unavailable | 602"
        for account, target in zip(accounts, (old_target, uncertain_target)):
            self.pool.reserve(account["email"], target)
        events = [
            {"stage": "email_eligibility", "email_changed": False},
            {"stage": "email_verify", "email_changed": None},
        ]
        with (self.root / "operations.jsonl").open("w", encoding="utf-8") as journal:
            for account, target, event in zip(accounts, (old_target, uncertain_target), events):
                journal.write(json.dumps(dict(event, account=account["email"], target_email=target["email"],
                                              status="blocked", reason=reason, time=timestamp())) + "\n")
        restarted = TargetPool(self.root)
        restarted.import_targets(self.targets)
        self.assertEqual(restarted.entries()[old_target["email"]]["status"], "unavailable")
        self.assertEqual(restarted.entries()[uncertain_target["email"]]["status"], "uncertain")
        with self.assertRaises(OperationError):
            restarted.reserve(accounts[0]["email"], old_target)
        tasks = restarted.plan(accounts)
        self.assertNotEqual(tasks[0]["target"]["email"], old_target["email"])
        self.assertEqual(tasks[1]["target"]["email"], uncertain_target["email"])

    def test_migrates_previous_version_logs_and_recovery_states(self):
        events = [
            {"target_email": "new0@example.com", "account": "legacy@example.com", "stage": "email_begin", "status": "blocked", "reason": "Email already linked to another account", "time": "2026-12-01T10:00:00+00:00"},
            {"target_email": "new1@example.com", "account": "partial@example.com", "stage": "verify_new_login", "status": "partial", "email_changed": True, "time": "2026-12-01T11:00:00+00:00"},
        ]
        (self.root / "operations.jsonl").write_text("[]\n{broken\n" + "\n".join(json.dumps(event) for event in events), encoding="utf-8")
        state_dir = self.root / "state"
        state_dir.mkdir()
        (state_dir / "job.json").write_text(json.dumps({
            "target_email": "new2@example.com", "original_email": "interrupted@example.com", "stage": "email_verify",
            "status": "started", "email_changed": None, "updated_at": "2026-12-01T12:00:00+00:00",
        }), encoding="utf-8")
        self.pool.import_targets(self.targets)
        entries = self.pool.entries()
        self.assertEqual([entries[f"new{number}@example.com"]["status"] for number in range(3)], ["linked", "used", "uncertain"])
        self.assertEqual(len(self.pool.plan(self.accounts(3))), 3)

    def test_migrates_success_export_without_splitting_hyphens_in_addresses(self):
        target = {"email": "some-mail@example.com", "code_api": "https://mail.example/code"}
        self.pool.import_targets([target])
        (self.root / "success.txt").write_text(f"some-mail@example.com-password-{SECRET}\n", encoding="utf-8")
        self.assertEqual(self.pool.entries()[target["email"]]["status"], "used")

    def test_legacy_unfinished_task_requires_original_destination_api_for_recovery(self):
        event = {"target_email": "legacy-target@example.com", "account": "old0@example.com",
                 "stage": "verify_new_login", "status": "partial", "email_changed": True,
                 "time": "2026-12-01T11:00:00+00:00"}
        (self.root / "operations.jsonl").write_text(json.dumps(event), encoding="utf-8")
        with self.assertRaisesRegex(OperationError, "接码 API 后恢复"):
            self.pool.plan(self.accounts(1))
        self.pool.import_targets([{"email": "legacy-target@example.com", "code_api": "https://mail.example/code"}])
        task = self.pool.plan(self.accounts(1))[0]
        self.assertEqual(task["target"]["email"], "legacy-target@example.com")
        self.assertFalse(task["completed"])

    def test_original_addresses_are_excluded_from_random_selection(self):
        self.pool.import_targets([{"email": "old0@example.com", "code_api": "https://mail.example/code"}])
        tasks = self.pool.plan(self.accounts(6))
        self.assertNotIn("old0@example.com", {task["target"]["email"] for task in tasks})

    def test_insufficient_available_mailboxes_reports_available_count(self):
        self.pool.reserve("someone@example.com", self.targets[0])
        with self.assertRaisesRegex(OperationError, "仅有 5 个可用"):
            self.pool.plan(self.accounts(6))

    def test_concurrent_claims_cannot_assign_one_target_to_different_accounts(self):
        barrier = threading.Barrier(2)
        def reserve(number):
            barrier.wait(3)
            try:
                self.pool.reserve(f"account{number}@example.com", self.targets[0])
                return True
            except OperationError:
                return False
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(reserve, range(2)))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(self.pool.entries()["new0@example.com"]["status"], "in_progress")

    def test_corrupt_pool_is_reported_without_resetting_consumed_statuses(self):
        self.pool.path.write_text('{"new0@example.com": {"status":"invalid"}}', encoding="utf-8")
        with self.assertRaises(OperationError):
            self.pool.import_targets(self.targets)

    def test_diagnostic_failures_do_not_consume_available_mailboxes(self):
        events = [
            {"target_email": "new0@example.com", "account": "old0@example.com", "stage": stage,
             "status": "failed", "time": f"2026-12-01T11:00:0{number}+00:00"}
            for number, stage in enumerate(("network_error", "http_response", "browser_template"))
        ]
        (self.root / "operations.jsonl").write_text("\n".join(json.dumps(event) for event in events), encoding="utf-8")
        self.assertEqual(self.pool.entries()["new0@example.com"]["status"], "available")


if __name__ == "__main__":
    unittest.main()
