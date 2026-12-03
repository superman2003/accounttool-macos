import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from operation_history import can_retry_connection, error_category, read_error_counts, read_latest_outcomes
from review_403 import read_latest_403


class ErrorStatisticsTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.journal = Path(root) / "operations.jsonl"

    def write(self, entries):
        self.journal.write_text("\n".join(json.dumps(item) for item in entries) + "\n{\n", encoding="utf-8-sig")

    def test_counts_once_per_account_and_prefers_explicit_reason(self):
        hold = {"account": "held@example.test", "stage": "email_begin", "status": "blocked", "http_status": 403}
        forbidden = {"account": "denied@example.test", "stage": "login", "status": "blocked", "http_status": 403}
        self.write([
            {**hold, "stage": "http_response"},
            {**hold, "account": " HELD@example.test ", "reason": "Email change is On Hold."},
            forbidden,
            {**forbidden, "status": "started", "http_status": None},
            {**forbidden, "account": "linked@example.test", "reason": "This email address is already linked to another account"},
            {**hold, "account": "temporary@example.test", "http_status": None, "error_code": "on_hold"},
        ])
        self.assertEqual(read_error_counts(self.journal), {
            "On hold（暂缓）": 2, "HTTP 403（换绑前）": 1, "目的邮箱已绑定": 1,
        })
        self.assertEqual(len(read_latest_403(self.journal)), 3)

    def test_distinguishes_403_before_and_after_email_change(self):
        base = {"status": "blocked", "http_status": 403}
        cases = (
            ({"stage": "login"}, "HTTP 403（换绑前）"),
            ({"stage": "verify_new_login", "status": "partial", "email_changed": True}, "HTTP 403（换绑后）"),
            ({"stage": "email_confirmed", "http_status": None, "reason": "HTTP 403"}, "HTTP 403（换绑后）"),
            ({"stage": "email_verify", "email_changed": False}, "HTTP 403（换绑前）"),
            ({"stage": "email_verify", "email_changed": None}, "HTTP 403（阶段待确认）"),
            ({"stage": "browser_email"}, "HTTP 403（换绑前）"),
            ({"stage": "browser_email", "status": "uncertain"}, "HTTP 403（阶段待确认）"),
            ({"stage": "http_response"}, "HTTP 403（阶段待确认）"),
        )
        for updates, category in cases:
            with self.subTest(updates=updates):
                self.assertEqual(error_category({**base, **updates}), category)

    def test_excludes_later_success_and_successful_browser_email(self):
        failure = {"account": "old@example.test", "stage": "login", "status": "blocked", "http_status": 403}
        self.write([
            failure,
            {"account": "OLD@example.test", "stage": "complete", "status": "success"},
            {**failure, "account": "browser@example.test"},
            {"account": "browser@example.test", "stage": "browser_email", "status": "partial", "email_changed": True},
            {"account": "timeout@example.test", "stage": "email_wait_code", "status": "timeout"},
            {"account": "server@example.test", "stage": "email_begin", "status": "failed", "reason": "HTTP 503"},
            {"account": "network@example.test", "stage": "login", "status": "failed", "reason": "curl 35"},
            None,
        ])
        self.assertEqual(read_error_counts(self.journal), {
            "等待超时": 1, "HTTP 503": 1, "网络或代理连接失败": 1,
        })

    def test_missing_journal_has_no_errors(self):
        self.assertEqual(read_error_counts(self.journal), {})

    def test_recent_login_required_has_its_own_category(self):
        base = {"stage": "email_begin", "status": "failed", "http_status": 401,
                "target_email": "new@example.test"}
        reauth = {**base, "account": "old@example.test", "reason": "Recent login required | reauth_required"}
        self.write([
            reauth,
            {**base, "account": "expired@example.test", "reason": "Expired access token"},
            {**base, "account": "code@example.test", "error_code": "reauth_required"},
        ])
        self.assertEqual(read_error_counts(self.journal), {"需要重新登录": 2, "HTTP 401": 1})
        self.assertFalse(can_retry_connection(reauth, "new@example.test"))

    def test_single_retry_accepts_only_confirmed_connection_failures(self):
        target = "new@example.test"
        entry = {"status": "failed", "stage": "login", "target_email": target, "reason": "Connection failed (curl 35)"}
        self.assertTrue(can_retry_connection(entry, target))
        self.assertFalse(can_retry_connection(entry, "other@example.test"))
        for updates in (
            {"request_sent": True}, {"http_status": 403}, {"reason": "On hold (curl 35)"},
            {"reason": "Connection timed out (curl 28)"}, {"stage": "verify_new_login"}, {"email_changed": True},
        ):
            self.assertFalse(can_retry_connection({**entry, **updates}, target), updates)

        account = "old@example.test"
        self.write([
            {**entry, "account": account},
            {"account": account, "target_email": target, "stage": "login", "status": "started"},
        ])
        self.assertFalse(can_retry_connection(read_latest_outcomes(self.journal, include_active=True)[0], target))
