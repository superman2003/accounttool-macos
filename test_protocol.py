import tempfile
import json
from concurrent.futures import ThreadPoolExecutor
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import change_email_2fa as change
import protocol_common as common


SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class FakeBackend:
    def __init__(self):
        self.email = "old@example.com"
        self.factors = [{"id": "old-factor", "factor_type": "totp"}]
        self.writes = []
        self.fail_at = None
        self.activated_before_timeout = False
        self.logged_out = False

    def get(self, path):
        if path == "me":
            return {"id": "user-1", "email": self.email}
        if path == "accounts/change_email/eligibility":
            return {"eligible": True, "eligibility_type": "password"}
        if path == "accounts/mfa_info":
            return {"mfa_enabled": bool(self.factors), "factors": {"totp": list(self.factors)}}
        if path == "accounts/sessions":
            if self.logged_out:
                raise common.OperationError("session revoked", http_status=401)
            return {"devices": [{"session_id": "current"}]}
        raise AssertionError(path)

    def logout_all(self):
        self.writes.append("accounts/logout_all")
        if self.fail_at == "accounts/logout_all":
            raise common.OperationError("logout timeout", "uncertain")
        self.logged_out = True

    def post(self, path, payload):
        self.writes.append(path)
        if self.fail_at == path:
            if path.endswith("activate_enrollment") and self.activated_before_timeout:
                self.factors = [{"id": "new-factor", "factor_type": "totp"}]
            status = "blocked" if path.endswith("begin") else "uncertain"
            raise common.OperationError("24-hour cooldown" if status == "blocked" else "network timeout", status)
        if path.endswith("change_email/begin"):
            return {"success": True}
        if path.endswith("change_email/verify"):
            self.email = payload["email"]
            return {"success": True}
        if path.endswith("disable_in_house"):
            self.factors = []
            return {"message": "disabled"}
        if path.endswith("/enroll"):
            return {"secret": SECRET, "session_id": "enroll-1", "factor": {"id": "new-factor"}}
        if path.endswith("activate_enrollment"):
            self.factors = [{"id": "new-factor", "factor_type": "totp"}]
            return {"success": True}
        raise AssertionError(path)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.backend = FakeBackend()
        patches = [
            patch.object(common, "ROOT", self.root),
            patch.object(change, "ROOT", self.root),
            patch.object(change, "Backend", return_value=self.backend),
            patch.object(change, "Mailbox"),
            patch.object(change, "fresh_totp", return_value="123456"),
            patch.object(change, "login", return_value={
                "user_id": "user-1", "email": "new@example.com", "authenticated_factor_id": "new-factor", "access_token": "fresh-at",
            }),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        self.addCleanup(self.temporary.cleanup)
        change.Mailbox.return_value.latest.return_value = None
        change.Mailbox.return_value.wait.return_value = "123456"

    def job(self):
        return change.ChangeJob(
            {"access_token": "secret-at", "email": "old@example.com", "user_id": "user-1"},
            {"email": "new@example.com", "code_api": "https://mail.example/code"},
            "original-pass", self.root / "success.txt",
        )

    def test_totp_rfc6238(self):
        self.assertEqual(common.totp(SECRET, now=59, digits=8), "94287082")

    def test_account_file_preserves_trailing_password_hyphen(self):
        path = self.root / "account.txt"
        path.write_text(f"old@example.com----password-----{SECRET}", encoding="utf-8")
        account = common.read_account(path)
        self.assertEqual(account["password"], "password-")
        self.assertEqual(account["totp_secret"], SECRET)

    def test_parallel_results_and_journal_writes_preserve_every_row(self):
        def write(number):
            job = self.job()
            job.target["email"] = f"new{number}@example.com"
            job.state = {"result_line": f"new{number}@example.com-password-{SECRET}"}
            job.export()
            job.export()
            common.record(f"old{number}@example.com", f"new{number}@example.com", "complete", "success")
        with ThreadPoolExecutor(max_workers=4) as executor:
            list(executor.map(write, range(12)))
        self.assertEqual(len((self.root / "success.txt").read_text(encoding="utf-8").splitlines()), 12)
        entries = [json.loads(line) for line in (self.root / "operations.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(entries), 12)
        self.assertEqual(len({entry["account"] for entry in entries}), 12)

    def test_mail_waiting_success_wrong_recipient_and_multiple_codes(self):
        self.assertIsNone(common.extract_mail_code({"code": 601, "data": None}, "new@example.com"))
        self.assertEqual(common.extract_mail_code({"code": 200, "data": {"code": "012345"}}, "new@example.com"), "012345")
        with self.assertRaises(common.OperationError):
            common.extract_mail_code({"code": 200, "data": {"email": "other@example.com", "code": "123456"}}, "new@example.com")
        with self.assertRaises(common.OperationError):
            common.extract_mail_code({"code": 200, "data": "123456 654321"}, "new@example.com")

    def test_success_and_repeated_execution_exports_once(self):
        first = self.job()
        first.run()
        writes = list(self.backend.writes)
        second = self.job()
        second.token = dict(first.token)
        second.run()
        self.assertEqual(self.backend.writes, writes)
        self.assertEqual((self.root / "success.txt").read_text().splitlines(), [f"new@example.com----original-pass----{SECRET}"])
        log = (self.root / "operations.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("original-pass", log)
        self.assertNotIn(SECRET, log)
        self.assertNotIn("secret-at", log)

    def test_email_begin_reauth_logs_in_with_original_credentials_then_resumes(self):
        job = self.job()
        job.old_secret = SECRET
        post = self.backend.post
        begin = "accounts/change_email/begin"

        def require_recent_login(path, payload):
            if path == begin and not self.backend.writes:
                self.backend.writes.append(path)
                raise common.OperationError("Recent login required | reauth_required", "blocked", 403)
            return post(path, payload)

        with patch.object(self.backend, "post", side_effect=require_recent_login):
            job.run()

        self.assertEqual(change.login.call_args_list[0].args, ("old@example.com", "original-pass", SECRET))
        self.assertEqual(self.backend.writes[:3], [begin, begin, "accounts/change_email/verify"])
        self.assertEqual(job.state["status"], "success")

    def test_saved_email_begin_reauth_retries_only_once(self):
        job = self.job()
        job.old_secret = SECRET
        job.initialize()
        job.save(stage="email_begin", status="blocked", last_error="reauth_required")
        resumed = self.job()
        resumed.old_secret = SECRET

        with patch.object(self.backend, "post", side_effect=common.OperationError("reauth_required", "blocked", 403)) as post:
            with self.assertRaisesRegex(common.OperationError, "reauth_required"):
                resumed.run()

        change.login.assert_called_once_with("old@example.com", "original-pass", SECRET)
        post.assert_called_once()
        change.Mailbox.return_value.wait.assert_not_called()

    def test_cooldown_records_blocked_and_does_not_modify_mfa(self):
        self.backend.fail_at = "accounts/change_email/begin"
        job = self.job()
        with self.assertRaises(common.OperationError) as result:
            job.run()
        job.failure(result.exception)
        self.assertEqual(job.state["status"], "blocked")
        self.assertFalse(job.state["email_changed"])
        self.assertFalse(job.state["mfa_rotated"])
        self.assertEqual(self.backend.writes, ["accounts/change_email/begin"])
        self.assertFalse((self.root / "success.txt").exists())

    def test_uncertain_email_write_remains_unknown(self):
        self.backend.fail_at = "accounts/change_email/verify"
        job = self.job()
        with self.assertRaises(common.OperationError) as result:
            job.run()
        job.failure(result.exception)
        self.assertIsNone(job.state["email_changed"])
        self.assertEqual(job.state["status"], "uncertain")
        self.assertFalse((self.root / "success.txt").exists())

    def test_partial_failure_preserves_actual_disabled_state(self):
        self.backend.fail_at = "accounts/mfa/enroll"
        job = self.job()
        with self.assertRaises(common.OperationError) as result:
            job.run()
        job.failure(result.exception)
        self.assertTrue(job.state["email_changed"])
        self.assertEqual(job.state["totp_state"], "disabled")
        self.assertEqual(job.state["status"], "partial")

    def test_ambiguous_activation_is_reconciled_without_another_rotation(self):
        self.backend.fail_at = "accounts/mfa/user/activate_enrollment"
        self.backend.activated_before_timeout = True
        first = self.job()
        first.run()
        self.assertTrue(first.state["mfa_rotated"])
        self.assertEqual(first.state["enrollment"]["secret"], SECRET)
        writes = list(self.backend.writes)
        self.backend.fail_at = None
        second = self.job()
        second.token = dict(first.token)
        second.run()
        self.assertEqual(self.backend.writes, writes)
        self.assertEqual(second.state["status"], "success")

    def test_email_write_response_failure_reconciles_the_actual_changed_email(self):
        original_post = self.backend.post

        def response_lost(path, payload):
            result = original_post(path, payload)
            if path == "accounts/change_email/verify":
                raise common.OperationError("response lost", "uncertain")
            return result

        self.backend.post = response_lost
        job = self.job()
        job.run()
        self.assertEqual(job.state["status"], "success")
        self.assertEqual(self.backend.writes.count("accounts/change_email/verify"), 1)

    def test_old_factor_disable_response_failure_reconciles_actual_factor_state(self):
        original_post = self.backend.post

        def response_lost(path, payload):
            result = original_post(path, payload)
            if path.endswith("disable_in_house"):
                raise common.OperationError("response lost", "uncertain")
            return result

        self.backend.post = response_lost
        job = self.job()
        job.run()
        self.assertEqual(job.state["status"], "success")
        self.assertEqual(self.backend.writes.count("accounts/mfa/user/disable_in_house"), 1)

    def test_wrong_account_id_rejects_before_writes(self):
        job = self.job()
        job.token["user_id"] = "other-user"
        with self.assertRaises(common.OperationError):
            job.run()
        self.assertEqual(self.backend.writes, [])

    def test_expired_at_resumes_from_saved_new_credentials(self):
        first = self.job()
        first.run()
        first.save(status="partial", sessions_revoked=False)
        writes = list(self.backend.writes)
        job = self.job()
        real_get = self.backend.get
        reads = 0

        def expired_once(path):
            nonlocal reads
            reads += 1
            if reads == 1:
                raise common.OperationError("expired", http_status=401)
            return real_get(path)

        self.backend.get = Mock(side_effect=expired_once)
        job.run()
        self.assertEqual(self.backend.writes, writes + ["accounts/logout_all"])
        change.login.assert_called_with("new@example.com", "original-pass", SECRET)

    def test_logout_failure_keeps_verified_credentials_and_can_resume(self):
        self.backend.fail_at = "accounts/logout_all"
        first = self.job()
        with self.assertRaises(common.OperationError) as result:
            first.run()
        first.failure(result.exception)
        self.assertEqual(first.state["status"], "partial")
        self.assertTrue(first.state["credentials_verified"])
        self.assertIsNone(first.state["sessions_revoked"])
        self.assertFalse((self.root / "success.txt").exists())
        first.save(result_line=f"new@example.com-original-pass-{SECRET}")
        rotations = self.backend.writes.count("accounts/mfa/enroll")
        self.backend.fail_at = None
        self.job().run()
        self.assertEqual(self.backend.writes.count("accounts/mfa/enroll"), rotations)
        self.assertEqual((self.root / "success.txt").read_text().splitlines(), [f"new@example.com----original-pass----{SECRET}"])

    def test_new_token_on_an_already_completed_account_is_also_logged_out(self):
        self.job().run()
        writes = list(self.backend.writes)
        second = self.job()
        second.run()
        self.assertEqual(self.backend.writes, writes + ["accounts/logout_all"])
        self.assertTrue(second.state["sessions_revoked"])

    def test_logout_endpoint_accepts_null_response_from_har(self):
        api = common.Backend({"access_token": "dummy"})
        response = Mock(ok=True)
        response.json.return_value = None
        api.request = Mock(return_value=response)
        api.logout_all()
        api.request.assert_called_once_with("POST", common.CHATGPT + "/backend-api/accounts/logout_all")

    def test_unconfirmed_logout_records_partial_instead_of_success(self):
        real_get = self.backend.get

        def sessions_still_active(path):
            if path == "accounts/sessions":
                return {"devices": [{"session_id": "active"}]}
            return real_get(path)

        self.backend.get = sessions_still_active
        job = self.job()
        with patch.object(change.time, "sleep"):
            with self.assertRaises(common.OperationError) as result:
                job.run()
        job.failure(result.exception)
        self.assertEqual(job.state["status"], "partial")
        self.assertIsNone(job.state["sessions_revoked"])
        self.assertTrue(job.state["logout_accepted"])

    def test_network_failure_does_not_replay_a_write(self):
        http = common.HTTP()
        http.session.request = Mock(side_effect=common.requests.RequestsError("timeout"))
        with self.assertRaises(common.OperationError) as result:
            http.request("POST", "https://chatgpt.com/backend-api/example")
        self.assertEqual(result.exception.status, "uncertain")
        self.assertEqual(http.session.request.call_count, 1)

    def test_state_write_failure_prevents_remote_mutation(self):
        job = self.job()
        with patch.object(change, "save_json", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                job.run()
        self.assertEqual(self.backend.writes, [])

    def test_invalid_at_does_not_leave_an_incomplete_recovery_file(self):
        job = self.job()
        self.backend.get = Mock(side_effect=common.OperationError("blocked", "blocked", 403))
        with self.assertRaises(common.OperationError) as result:
            job.run()
        job.failure(result.exception)
        self.assertFalse(job.state_path.exists())
        self.assertEqual(self.backend.writes, [])


if __name__ == "__main__":
    unittest.main()
