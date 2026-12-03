import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from email_hold import active_email_holds, hold_deadline


class EmailHoldTests(unittest.TestCase):
    def setUp(self):
        self.observed = datetime(2026, 12, 2, 8, tzinfo=timezone.utc)
        self.event = {
            "account": "original@example.test", "target_email": "destination@example.test",
            "stage": "email_begin", "status": "blocked", "http_status": 403,
            "reason": "This email change is on hold", "time": self.observed.isoformat(),
        }

    def test_default_is_two_hours_and_honors_longer_service_wait(self):
        self.assertEqual(hold_deadline(self.event), self.observed + timedelta(hours=2))
        self.assertEqual(hold_deadline({**self.event, "reason": "This email change is on hold for 24 hours"}),
                         self.observed + timedelta(hours=24))
        self.assertEqual(hold_deadline({**self.event, "reason": "24-hour cooldown"}),
                         self.observed + timedelta(hours=24))
        self.assertEqual(hold_deadline({**self.event, "retry_after": "14400"}), self.observed + timedelta(hours=4))
        self.assertEqual(hold_deadline({**self.event, "retry_after": "Wed, 02 Dec 2026 14:00:00 GMT"}),
                         self.observed + timedelta(hours=6))

    def test_journal_tracks_original_account_until_expiry_without_extending_local_skips(self):
        journal = Path(self.enterContext(TemporaryDirectory())) / "operations.jsonl"
        later = self.observed + timedelta(hours=1)
        records = [
            {**self.event, "account": " ORIGINAL@example.test "},
            {**self.event, "stage": "login", "status": "success", "reason": "", "time": later.isoformat()},
            {**self.event, "status": "cooldown", "time": later.isoformat()},
            {**self.event, "account": "other@example.test", "reason": "HTTP 403"},
        ]
        journal.write_text("\n".join(json.dumps(entry) for entry in records) + "\n{\n", encoding="utf-8")
        expected = self.observed + timedelta(hours=2)
        self.assertEqual(active_email_holds(journal, now=later), {"original@example.test": expected})
        self.assertEqual(active_email_holds(journal, now=expected), {})

    def test_an_earlier_longer_hold_remains_in_effect(self):
        journal = Path(self.enterContext(TemporaryDirectory())) / "operations.jsonl"
        later = self.observed + timedelta(hours=1)
        original_hold = {**self.event, "reason": "This email change is on hold for 24 hours"}
        journal.write_text(json.dumps(original_hold) + "\n" + json.dumps({**self.event, "time": later.isoformat()}) + "\n", encoding="utf-8")
        self.assertEqual(active_email_holds(journal, now=later + timedelta(hours=3)), {
            "original@example.test": self.observed + timedelta(hours=24),
        })
