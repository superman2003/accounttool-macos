import unittest
from unittest.mock import Mock, patch

from curl_cffi import CurlOpt, requests

import protocol_common as common


def response(status=200, headers=None):
    value = Mock(status_code=status, headers=headers or {}, text="")
    return value


class RetryTests(unittest.TestCase):
    def test_403_logs_challenge_metadata_and_omits_cookies(self):
        rejected = response(403, {"server": "cloudflare", "cf-ray": "trace-id", "cf-mitigated": "challenge", "set-cookie": "private-cookie"})
        rejected.text = '<html><title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/test"></script></html>'
        self.http.session.request = Mock(return_value=rejected)
        self.assertIs(self.http.request("GET", common.AUTH + "/oauth/authorize?token=private"), rejected)
        fields = common.record.call_args.kwargs
        self.assertTrue(fields["challenge_detected"])
        self.assertEqual(fields["page_title"], "Just a moment...")
        self.assertEqual(fields["response_headers"]["cf-ray"], "trace-id")
        self.assertNotIn("set-cookie", fields["response_headers"])
        self.assertNotIn("token=private", str(common.record.call_args))

    def test_403_without_challenge_keeps_cause_unknown(self):
        rejected = response(403, {"content-type": "text/html"})
        rejected.text = "<title>Access denied for example@example.com</title>"
        fields = common.rejected_response_details(rejected)
        self.assertFalse(fields["challenge_detected"])
        self.assertNotIn("example@example.com", fields["page_title"])

    def setUp(self):
        self.events = []
        self.options = {"browser": "chrome136", "proxy": None, "mail_use_proxy": False, "retry_attempts": 5, "progress": self.events.append}
        for replacement in (
            patch.object(common, "current_connection", return_value=self.options),
            patch.object(common.time, "sleep"),
            patch.object(common, "record"),
            patch.object(common.random, "uniform", return_value=0),
        ):
            replacement.start()
            self.addCleanup(replacement.stop)
        self.http = common.HTTP()
        self.addCleanup(self.http.session.close)

    def test_tls_handshake_retries_on_a_new_connection_and_recovers(self):
        error = requests.exceptions.SSLError("handshake failed", code=35)
        expected = response()
        original_headers = dict(self.http.session.headers)
        self.http.session.cookies.set("session", "retained", domain="chatgpt.com")

        def perform(method, url, **kwargs):
            if self.http.session.request.call_count == 1:
                raise error
            self.assertEqual(self.http.session.curl_options[CurlOpt.FRESH_CONNECT], 1)
            self.assertEqual(self.http.session.curl_options[CurlOpt.FORBID_REUSE], 1)
            return expected

        self.http.session.request = Mock(side_effect=perform)
        self.assertIs(self.http.request("GET", common.CHATGPT + "/public"), expected)
        self.assertEqual(self.http.session.request.call_count, 2)
        self.assertEqual(dict(self.http.session.headers), original_headers)
        self.assertEqual(self.http.session.cookies.get("session"), "retained")
        self.assertNotIn(CurlOpt.FRESH_CONNECT, self.http.session.curl_options)
        self.assertIn("curl 35", self.events[0])
        self.assertIn("2/5", self.events[0])
        self.assertEqual(common.record.call_count, 2)

    def test_all_five_failed_attempts_are_reported(self):
        self.http.session.request = Mock(side_effect=requests.exceptions.SSLError("handshake failed", code=35))
        with self.assertRaises(common.OperationError) as raised:
            self.http.request("GET", common.CHATGPT + "/public")
        self.assertEqual(self.http.session.request.call_count, 5)
        self.assertEqual(len(self.events), 4)
        self.assertEqual(raised.exception.curl_code, 35)
        self.assertEqual(raised.exception.request_sent, False)
        self.assertIn("5 次", str(raised.exception))
        self.assertEqual([call.args[0] for call in common.time.sleep.call_args_list], [1, 2, 4, 8])

    def test_two_tls_failures_switch_browser_template_and_keep_session(self):
        self.options.update(tls_fallback=True, browser="chrome133a", browser_templates_tried=["chrome133a"])
        self.http.session.cookies.set("session", "retained", domain="chatgpt.com")
        self.http.session.request = Mock(side_effect=[requests.exceptions.SSLError("handshake failed", code=35),
                                                    requests.exceptions.SSLError("handshake failed", code=35), response()])
        self.http.request("GET", common.CHATGPT + "/public")
        self.assertEqual(self.options["browser"], "chrome136")
        self.assertEqual(self.http.session.impersonate, "chrome136")
        self.assertEqual(self.http.session.cookies.get("session"), "retained")
        self.assertTrue(any("chrome133a 切换为 chrome136" in event for event in self.events))
        self.assertTrue(any(call.args[2] == "browser_template" for call in common.record.call_args_list))

    def test_successful_handshake_resets_consecutive_tls_failure_count(self):
        self.options.update(tls_fallback=True, tls_failures=1, browser_templates_tried=["chrome136"])
        self.http.session.request = Mock(return_value=response())
        self.http.request("GET", common.CHATGPT + "/public")
        self.assertEqual(self.options["tls_failures"], 0)

    def test_http_403_does_not_switch_templates(self):
        self.options.update(tls_fallback=True, browser_templates_tried=["chrome136"])
        forbidden = response(403)
        forbidden.json.side_effect = ValueError("html")
        self.http.session.request = Mock(return_value=forbidden)
        with self.assertRaises(common.OperationError):
            self.http.json("GET", common.CHATGPT + "/public")
        self.assertEqual(self.options["browser"], "chrome136")
        self.assertFalse(any(call.args[2] == "browser_template" for call in common.record.call_args_list))

    def test_tls_fallback_tries_distinct_templates_within_existing_retry_limit(self):
        self.options.update(tls_fallback=True, browser="chrome133a", browser_templates_tried=["chrome133a"])
        used = []
        def fail(*args, **kwargs):
            used.append(self.http.session.impersonate)
            raise requests.exceptions.SSLError("handshake failed", code=35)
        self.http.session.request = Mock(side_effect=fail)
        with self.assertRaises(common.OperationError):
            self.http.request("GET", common.CHATGPT + "/public")
        self.assertEqual(used, ["chrome133a", "chrome133a", "chrome136", "chrome136", "chrome131"])
        self.assertEqual(len(self.options["browser_templates_tried"]), 3)

    def test_diagnostics_remove_proxy_credentials_and_url_query(self):
        options = {"proxy": "http://proxy-user:proxy-pass@proxy.example:8080"}
        error = Exception("proxy-user proxy-pass http://proxy-user:proxy-pass@proxy.example:8080 https://auth.openai.com/log-in?private=query")
        detail = common.network_error_detail(error, options)
        for secret in ("proxy-user", "proxy-pass", "private=query"):
            self.assertNotIn(secret, detail)
        self.assertIn("https://auth.openai.com/log-in", detail)

    def test_redirect_location_is_logged_with_query_and_credentials_removed(self):
        redirect = response(302, {"Location": "https://user:password@auth.openai.com/log-in?token=private-token#secret"})
        redirect.json.side_effect = ValueError("not JSON")
        self.http.session.request = Mock(return_value=redirect)
        with self.assertRaises(common.OperationError) as raised:
            self.http.json("POST", common.AUTH + "/api/accounts/password/verify")
        self.assertIn("服务器要求跳转至 https://auth.openai.com/log-in", str(raised.exception))
        self.assertNotIn("password@", str(raised.exception))
        self.assertNotIn("private-token", str(raised.exception))
        self.assertEqual(common.record.call_args.kwargs["redirect_address"], "https://auth.openai.com/log-in")

    def test_https_write_can_retry_when_handshake_failed_before_send(self):
        self.http.session.request = Mock(side_effect=[requests.exceptions.SSLError("handshake failed", code=35), response()])
        self.http.request("POST", common.CHATGPT + "/write", json={"code": "123456"})
        self.assertEqual(self.http.session.request.call_count, 2)
        self.assertFalse(self.http.session.request.call_args.kwargs["allow_redirects"])

    def test_write_timeout_or_receive_error_stays_uncertain(self):
        for code in (28, 55, 56, 92):
            with self.subTest(code=code):
                self.http.session.request = Mock(side_effect=requests.RequestsError("timeout or response interrupted", code=code))
                with self.assertRaises(common.OperationError) as raised:
                    self.http.request("POST", common.CHATGPT + "/write")
                self.assertEqual(self.http.session.request.call_count, 1)
                self.assertEqual(raised.exception.status, "uncertain")

    def test_write_http_503_stays_a_single_attempt(self):
        self.http.session.request = Mock(return_value=response(503))
        self.assertEqual(self.http.request("POST", common.CHATGPT + "/write").status_code, 503)
        self.assertEqual(self.http.session.request.call_count, 1)

    def test_non_json_redirect_reports_method_endpoint_and_status_without_query_secrets(self):
        redirect = response(302)
        redirect.json.side_effect = ValueError("not JSON")
        self.http.session.request = Mock(return_value=redirect)
        with self.assertRaises(common.OperationError) as raised:
            self.http.json("POST", common.CHATGPT + "/api/auth/signin/openai?secret=private-token")
        self.assertIn("POST /api/auth/signin/openai", str(raised.exception))
        self.assertIn("HTTP 302", str(raised.exception))
        self.assertNotIn("private-token", str(raised.exception))
        self.assertEqual(raised.exception.http_status, 302)

    def test_certificate_validation_error_stops_with_a_blocked_result(self):
        self.http.session.request = Mock(side_effect=requests.exceptions.SSLError("certificate invalid", code=60))
        with self.assertRaises(common.OperationError) as raised:
            self.http.request("GET", common.CHATGPT + "/public")
        self.assertEqual(raised.exception.status, "blocked")
        self.assertEqual(self.http.session.request.call_count, 1)

    def test_rate_limit_honors_retry_after(self):
        self.http.session.request = Mock(side_effect=[response(429, {"Retry-After": "10"}), response()])
        self.http.request("GET", common.CHATGPT + "/public")
        common.time.sleep.assert_called_once_with(10)

    def test_proxy_authentication_failure_is_recorded_without_repeated_requests(self):
        relay = Mock(last_error=None, last_error_stage=None, last_http_status=None)
        self.options["relay"] = relay

        def denied(*args, **kwargs):
            relay.last_error = "CONNECT returned 407"
            relay.last_error_stage = "connect"
            relay.last_http_status = 407
            raise requests.exceptions.ProxyError("CONNECT failed", code=56)

        self.http.session.request = Mock(side_effect=denied)
        with self.assertRaises(common.OperationError) as raised:
            self.http.request("POST", common.CHATGPT + "/write")
        self.assertEqual(raised.exception.status, "blocked")
        self.assertEqual(self.http.session.request.call_count, 1)


if __name__ == "__main__":
    unittest.main()
