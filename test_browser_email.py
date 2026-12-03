import threading
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from playwright.sync_api import Error as PlaywrightError, sync_playwright

from browser_email import BrowserChangeError, EmailChange, change_in_edge


ORIGINAL = "old@example.test"
TARGET = "new@example.test"
FIXTURE_HOST = "browser-change.example.test"
ACCOUNT_PAGE = f'<div role="dialog"><button>Account</button><p>Email</p><a href="/form">{ORIGINAL}</a></div>'
LOGIN_FORM = '''<form method="post" action="/login-submit">
    <label>Email <input name="email" type="email"></label>
    <label>Password <input name="password" type="password"></label>
    <button>Continue</button>
</form>'''
CHANGE_FORM = '''<div role="dialog"><form method="post" action="/send">
    <label>New email <input name="email" type="email"></label>
    <button>Send verification email</button>
</form></div>'''
VERIFY_FORM = '''<div role="dialog"><form method="post" action="/verify">
    <label>Code <input name="code" autocomplete="one-time-code"></label><button>Verify</button>
</form></div>'''


class BrowserEmailTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        try:
            cls.browser = playwright.chromium.launch(channel="msedge", chromium_sandbox=True)
        except PlaywrightError as error:
            if "distribution" in str(error) and "not found" in str(error):
                raise unittest.SkipTest("Microsoft Edge is not installed") from error
            raise
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.enterContext(patch("browser_email.SITE", "https://" + FIXTURE_HOST))
        self.enterContext(patch("browser_email.TRUSTED_HOSTS", {FIXTURE_HOST}))
        self.context = self.browser.new_context(service_workers="block")
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.requests = []
        self.sent = 0
        self.requires_login = False
        self.responses = {
            "/": (200, ACCOUNT_PAGE), "/form": (200, CHANGE_FORM), "/send": (200, VERIFY_FORM),
            "/auth/login": (200, LOGIN_FORM),
            "/verify": (200, '<p role="status">Your email address has been updated.</p>'),
        }
        self.context.route("**/*", self.serve_fixture)

    def serve_fixture(self, route):
        path = urlsplit(route.request.url).path
        self.requests.append((route.request.method, path, parse_qs(route.request.post_data or "")))
        if path == "/" and self.requires_login:
            route.fulfill(body='<meta http-equiv="refresh" content="0;url=/auth/login">', content_type="text/html")
            return
        status, body = self.responses.get(path, (404, ""))
        route.fulfill(status=status, body=body, content_type="text/html; charset=utf-8")

    def mark_submission(self):
        self.sent += 1

    def run_change(self, original=ORIGINAL, progress=lambda text: None, timeout=2):
        flow = EmailChange(self.page, threading.Event(), progress)
        flow.change(original, TARGET, self.mark_submission, timeout)

    def test_submits_once_then_waits_for_the_user_to_verify(self):
        def verify_as_user(message):
            if self.page.url.endswith("/send"):
                code = self.page.get_by_role("textbox", name="Code")
                self.assertEqual(code.input_value(), "")
                code.fill("000000")
                self.page.get_by_role("button", name="Verify").click()

        self.run_change(progress=verify_as_user)
        self.assertEqual(self.sent, 1)
        self.assertEqual([request for request in self.requests if request[0] == "POST"], [
            ("POST", "/send", {"email": [TARGET]}), ("POST", "/verify", {"code": ["000000"]}),
        ])

    def test_never_submits_with_a_different_account(self):
        with self.assertRaises(BrowserChangeError):
            self.run_change(original="other@example.test")
        self.assertEqual(self.sent, 0)
        self.assertNotIn("/form", [path for _, path, _ in self.requests])

    def test_initial_403_stops_even_if_the_response_has_account_controls(self):
        self.responses["/"] = (403, ACCOUNT_PAGE)
        with self.assertRaises(BrowserChangeError) as rejected:
            self.run_change()
        self.assertEqual(rejected.exception.http_status, 403)
        self.assertEqual(self.sent, 0)
        self.assertNotIn("/form", [path for _, path, _ in self.requests])

    def test_login_only_fills_the_selected_email(self):
        self.requires_login = True
        with self.assertRaises(BrowserChangeError):
            self.run_change(timeout=0.8)
        self.assertEqual(self.page.get_by_role("textbox", name="Email").input_value(timeout=1000), ORIGINAL)
        self.assertEqual(self.page.get_by_label("Password").input_value(timeout=1000), "")
        self.assertFalse(any(method == "POST" for method, _, _ in self.requests))

    def test_403_keeps_the_window_until_the_user_closes_it(self):
        self.requires_login = True
        self.responses["/auth/login"] = (403, LOGIN_FORM)
        denials = []

        def take_over(error):
            denials.append(error.http_status)
            try:
                self.assertFalse(self.page.is_closed())
                self.assertEqual(self.page.get_by_role("textbox", name="Email").input_value(timeout=1000), "")
            finally:
                self.page.close()

        with patch("browser_email.sync_playwright") as driver:
            browser = driver.return_value.__enter__.return_value.chromium
            browser.launch_persistent_context.return_value = self.context
            with self.assertRaises(BrowserChangeError) as rejected:
                change_in_edge(
                    "unused", ORIGINAL, TARGET, threading.Event(), lambda text: None, self.mark_submission,
                    on_forbidden=take_over, timeout=0.8,
                )
        self.assertEqual(rejected.exception.http_status, 403)
        self.assertEqual(denials, [403])
        self.assertEqual(self.sent, 0)
        self.assertFalse(any(method == "POST" for method, _, _ in self.requests))

    def test_403_after_submit_stops_without_a_second_attempt(self):
        self.responses["/send"] = (403, VERIFY_FORM)
        with self.assertRaises(BrowserChangeError) as rejected:
            self.run_change()
        self.assertEqual(rejected.exception.http_status, 403)
        self.assertEqual(self.sent, 1)
        self.assertEqual([path for method, path, _ in self.requests if method == "POST"], ["/send"])

    def test_expiration_leaves_verification_unsubmitted(self):
        with self.assertRaises(BrowserChangeError):
            self.run_change(timeout=0.8)
        self.assertEqual(self.sent, 1)
        self.assertEqual(self.page.get_by_role("textbox", name="Code").input_value(), "")
        self.assertNotIn("/verify", [path for _, path, _ in self.requests])
