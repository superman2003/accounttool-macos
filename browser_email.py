"""Drive the visible email-change form in a user-authenticated Edge session."""

import re
from contextlib import suppress
from time import monotonic
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError, sync_playwright


SITE = "https://chatgpt.com"
TRUSTED_HOSTS = {"chatgpt.com", "auth.openai.com"}
SETTINGS = re.compile(r"^(Settings|设置|設定)$", re.I)
ACCOUNT = re.compile(r"^(Account|账户|账号|帳戶|帳號)$", re.I)
EMAIL = re.compile(r"^(Email(?: address)?|电子邮件(?:地址)?|邮箱(?:地址)?|電子郵件(?:地址)?)$", re.I)
NEW_EMAIL = re.compile(r"^(New email(?: address)?|新邮箱(?:地址)?|新电子邮件(?:地址)?|新電子郵件(?:地址)?)$", re.I)
SEND = re.compile(r"^(Send verification email|发送验证邮件|发送验证电子邮件|傳送驗證電子郵件|發送驗證電子郵件)$", re.I)
VERIFY = re.compile(r"^(Verify|Verify email(?: address)?|验证|验证邮箱|驗證|驗證電子郵件)$", re.I)
SUCCESS = re.compile(r"^(?:(?:Your )?email(?: address)? (?:was |has been )?(?:changed|updated)(?: successfully)?|(?:邮箱|电子邮件地址|電子郵件地址)(?:已更新|更新成功|已更改|更改成功))[.!。]?$", re.I)
ADDRESS = re.compile(r"[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+")


class BrowserChangeError(Exception):
    def __init__(self, message, http_status=None):
        super().__init__(message)
        self.http_status = http_status


def visible_one(locator):
    matches = locator.filter(visible=True)
    return matches if matches.count() == 1 else None


class EmailChange:
    def __init__(self, page, cancel, progress):
        self.page = page
        self.cancel = cancel
        self.progress = progress
        self.http_status = None
        self.opened_controls = set()
        page.on("response", self.note_response)
        page.on("framenavigated", self.note_navigation)

    def note_response(self, response):
        url = urlsplit(response.url)
        if (url.scheme == "https" and url.hostname in TRUSTED_HOSTS and url.port in (None, 443)
                and response.status in (403, 429) and response.request.resource_type in ("document", "fetch", "xhr")):
            self.http_status = self.http_status or response.status

    def note_navigation(self, frame):
        if frame == self.page.main_frame:
            self.opened_controls.clear()

    def check(self):
        if self.http_status:
            raise BrowserChangeError(f"官网返回 HTTP {self.http_status}，该条任务已停止。", self.http_status)
        if self.cancel.is_set() or self.page.is_closed():
            raise BrowserChangeError("浏览器换绑已停止。")

    def on_site(self):
        return self.page.url.startswith(SITE + "/")

    def click(self, locator):
        self.check()
        if not self.on_site():
            raise BrowserChangeError("当前不在 ChatGPT 官网账号设置，任务已停止。")
        locator.click(timeout=5000)
        self.check()

    def open_once(self, name, locator):
        control = visible_one(locator)
        if control is not None and name not in self.opened_controls:
            self.opened_controls.add(name)
            self.click(control)

    def wait_for(self, find, timeout, message):
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            self.check()
            found = find() if self.on_site() else None
            self.check()
            if found is not None:
                return found
            self.page.wait_for_timeout(300)
        self.check()
        raise BrowserChangeError(message)

    def account_dialog(self):
        dialogs = self.page.get_by_role("dialog")
        settings = dialogs.filter(has=self.page.get_by_text(ACCOUNT))
        dialog = visible_one(settings)
        if dialog is not None:
            if visible_one(dialog.get_by_text(EMAIL)) is not None:
                return dialog
            self.open_once("account", dialog.get_by_role("tab", name=ACCOUNT).or_(dialog.get_by_role("button", name=ACCOUNT)))
        elif dialogs.filter(visible=True).count() == 0:
            menu = self.page.get_by_role("menuitem", name=SETTINGS)
            if visible_one(menu) is not None:
                self.open_once("settings", menu)
            else:
                self.open_once("profile", self.page.get_by_test_id("profile-button"))
        return None

    def prefill_login_email(self, email):
        if "login_email" in self.opened_controls:
            return
        field = visible_one(self.page.locator('form input[type="email"], form input[autocomplete="email"]'))
        if field is None:
            return
        self.opened_controls.add("login_email")
        self.check()
        if not field.input_value(timeout=1000):
            field.fill(email, timeout=1000)

    def change(self, original, target, before_submit, timeout):
        self.progress("正在打开官网。若浏览器尚未登录，请在网页完成登录。")
        self.page.goto(SITE + "/#settings/Account", wait_until="domcontentloaded", timeout=30000)
        self.check()

        def signed_in_account():
            if urlsplit(self.page.url).path.rstrip("/") == "/auth/login":
                self.prefill_login_email(original)
                return None
            return self.account_dialog()

        account = self.wait_for(signed_in_account, timeout, "未能打开官网的账号设置。")
        current = visible_one(account.get_by_text(re.compile(rf"^{re.escape(original)}$", re.I)))
        if current is None:
            raise BrowserChangeError("官网账号设置中的邮箱与选中的原账号不一致，未提交换绑。")
        self.click(current)

        def email_form():
            button = visible_one(self.page.get_by_role("dialog").get_by_role("button", name=SEND))
            if button is None:
                return None
            form = button.locator("xpath=ancestor::*[@role='dialog'][1]")
            field = visible_one(form.get_by_role("textbox", name=NEW_EMAIL).or_(form.locator('input[type="email"]')))
            return (field, button) if field is not None else None

        field, send = self.wait_for(email_form, 12, "官网未显示可识别的邮箱换绑表单。")
        field.fill(target, timeout=5000)
        self.check()
        before_submit()
        self.click(send)
        self.progress("已提交新邮箱。请在网页完成官网验证。若被登出，请用新邮箱重新登录以核对结果。")
        saw_verification = False

        def confirmed():
            nonlocal saw_verification
            notification = self.page.get_by_role("alert").or_(self.page.get_by_role("status"))
            if visible_one(notification.get_by_text(SUCCESS)) is not None:
                return True
            verification = self.page.get_by_role("dialog").get_by_role("button", name=VERIFY)
            if verification.filter(visible=True).count() or self.page.locator('input[autocomplete="one-time-code"]:visible').count():
                saw_verification = True
                return None
            if not saw_verification:
                return None
            dialog = self.account_dialog()
            if dialog is not None and visible_one(dialog.get_by_text(re.compile(rf"^{re.escape(target)}$", re.I))) is not None:
                return True
            return None

        self.wait_for(confirmed, timeout, "已提交新邮箱，等待验证后仍无法从官网确认结果。")


def wait_for_manual_close(context, cancel):
    while not cancel.is_set() and context.pages:
        page = context.pages[0]
        try:
            page.wait_for_timeout(300)
        except PlaywrightError:
            if not page.is_closed():
                raise


def change_in_edge(profile, original, target, cancel, progress, before_submit, *, on_forbidden, timeout=600):
    with sync_playwright() as playwright:
        try:
            context = playwright.chromium.launch_persistent_context(
                profile, channel="msedge", headless=False, viewport=None,
                accept_downloads=False, chromium_sandbox=True, timeout=30000,
            )
        except PlaywrightError as error:
            raise BrowserChangeError("无法启动 Microsoft Edge，请确认已安装并关闭正在使用的换绑窗口。") from error
        try:
            page = next((tab for tab in context.pages if tab.url == "about:blank"), None) or context.new_page()
            change = EmailChange(page, cancel, progress)
            try:
                try:
                    change.change(original, target, before_submit, timeout)
                except PlaywrightError as error:
                    change.check()
                    raise BrowserChangeError("官网页面未能继续操作。请查看换绑记录核对结果。") from error
            except BrowserChangeError as error:
                if error.http_status == 403:
                    page.remove_listener("response", change.note_response)
                    page.remove_listener("framenavigated", change.note_navigation)
                    try:
                        on_forbidden(error)
                    finally:
                        wait_for_manual_close(context, cancel)
                raise
        finally:
            with suppress(PlaywrightError):
                context.close()
