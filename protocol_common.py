"""Shared HTTP, credential and durable-file handling for the two programs."""

import base64
import binascii
import hashlib
import hmac
import html
import json
import os
import re
import random
import struct
import sys
import tempfile
import time
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit, unquote

from curl_cffi import CurlOpt, requests
from connection_options import BROWSER_PRESETS, current_connection


if sys.platform == "darwin":
    ROOT = Path.home() / "Library" / "Application Support" / "AccountTool"
else:
    ROOT = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
CHATGPT = "https://chatgpt.com"
AUTH = "https://auth.openai.com"
_journal_lock = threading.Lock()


class OperationError(Exception):
    def __init__(self, message, status="failed", http_status=None, curl_code=None, request_sent=None, retry_after=None):
        super().__init__(message)
        self.status = status
        self.http_status = http_status
        self.curl_code = curl_code
        self.request_sent = request_sent
        self.retry_after = retry_after


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def atomic_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as output:
            temporary = Path(output.name)
            output.write(text)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()


def save_json(path, value):
    atomic_write(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


@contextmanager
def exclusive_run(lock_path=None, blocking=False):
    """The OS releases this lock even when the process crashes."""
    with Path(lock_path or ROOT / ".protocol.lock").open("a+b") as lock:
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise OperationError("已有程序在运行，请等待该次操作结束。", "busy") from error
        try:
            yield
        finally:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_UN)


def exclusive_account(email):
    directory = ROOT / "state"
    directory.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(email.strip().lower().encode()).hexdigest()[:24]
    return exclusive_run(directory / (key + ".lock"))


def record(account, target, stage, status, reason="", **fields):
    batch_id = current_connection().get("batch_id")
    if batch_id:
        fields.setdefault("batch_id", batch_id)
    entry = {
        "time": timestamp(),
        "account": account,
        "target_email": target,
        "stage": stage,
        "status": status,
        "reason": reason,
        **fields,
    }
    with _journal_lock, exclusive_run(ROOT / ".journal.lock", blocking=True):
        with (ROOT / "operations.jsonl").open("a", encoding="utf-8") as output:
            output.write(json.dumps(entry, ensure_ascii=False) + "\n")
            output.flush()
            os.fsync(output.fileno())


def normalize_secret(secret):
    secret = secret.strip()
    if secret.startswith("otpauth://"):
        secret = parse_qs(urlsplit(secret).query).get("secret", [""])[0]
    secret = re.sub(r"\s", "", secret).upper().rstrip("=")
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except (ValueError, binascii.Error) as error:
        raise OperationError("2FA 密钥必须是 Base32 密钥或 otpauth 地址。") from error
    if not key:
        raise OperationError("2FA 密钥为空。")
    return secret


def totp(secret, now=None, digits=6):
    secret = normalize_secret(secret)
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int(time.time() if now is None else now) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**digits)).zfill(digits)


def fresh_totp(secret):
    remaining = 30 - time.time() % 30
    if remaining < 5:
        time.sleep(remaining + 0.2)
    return totp(secret)


def split_account_fields(text):
    """Keep password hyphens between the first and last four-hyphen delimiters."""
    email, separator, remainder = text.strip().partition("----")
    password, last_separator, secret = remainder.rpartition("----")
    if not separator or not last_separator:
        raise OperationError("账号格式应为 原邮箱----密码----原2FA密钥。")
    return email, password, secret


def read_account(path):
    text = Path(path).read_text(encoding="utf-8-sig").strip()
    if text.startswith("{"):
        account = json.loads(text)
    else:
        parts = split_account_fields(text)
        account = dict(zip(("email", "password", "totp_secret"), parts))
    if not isinstance(account, dict) or not all(isinstance(account.get(key), str) and account[key] for key in ("email", "password", "totp_secret")):
        raise OperationError("账号文件缺少 email、password 或 totp_secret。")
    account["email"] = account["email"].strip().lower()
    account["totp_secret"] = normalize_secret(account["totp_secret"])
    return account


def response_reason(data):
    if not isinstance(data, dict):
        return "服务器返回了未识别的数据结构。"
    detail = data.get("error") or data.get("detail") or data
    if isinstance(detail, str):
        return detail[:800]
    if isinstance(detail, dict):
        messages = [str(detail[key]) for key in ("message", "code", "type", "reason") if detail.get(key)]
        if messages:
            return " | ".join(messages)[:800]
    return json.dumps(data, ensure_ascii=False)[:800]


def response_address(url):
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "未识别地址"
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "未识别地址"
    return parsed.scheme + "://" + parsed.hostname + parsed.path


def network_error_detail(error, options):
    message = str(error)
    for value in (options.get("proxy"),):
        if value:
            proxy = urlsplit(value)
            for secret in (value, proxy.username, proxy.password, unquote(proxy.username or ""), unquote(proxy.password or "")):
                if secret:
                    message = message.replace(secret, "[已隐藏]")
    return re.sub(r"https?://[^\s<>]+", lambda match: response_address(match.group()), message)[:1200]


def rejected_response_details(response):
    headers = {}
    for name in ("server", "content-type", "cf-ray", "cf-mitigated", "x-request-id", "request-id", "retry-after"):
        value = response.headers.get(name)
        if isinstance(value, str):
            headers[name] = value[:200]
    body = response.text[:65536]
    title_match = re.search(r"<title\b[^>]*>(.*?)</title\s*>", body, re.I | re.S)
    title = ""
    if title_match:
        title = html.unescape(re.sub(r"<[^>]+>", "", title_match.group(1)))
        title = re.sub(r"\s+", " ", title).strip()
        title = re.sub(r"[\w.+-]+@[\w.-]+", "[邮箱已隐藏]", title)
        title = re.sub(r"https?://\S+", "[链接已隐藏]", title)[:180]
    challenge = headers.get("cf-mitigated", "").lower() == "challenge" or any(
        marker in body.lower() for marker in ("/cdn-cgi/challenge-platform/", "cf-chl-", "verify you are human", "just a moment")
    )
    return {"response_headers": headers, "page_title": title, "challenge_detected": challenge}


class HTTP:
    def __init__(self, mailbox=False):
        options = current_connection()
        proxy = options["proxy"] if not mailbox or options["mail_use_proxy"] else None
        self.session = requests.Session(impersonate=options["browser"], proxy=proxy, timeout=30)

    def request(self, method, url, *, retry_attempts=None, **kwargs):
        """Retry reads and HTTPS writes that failed before application data was sent."""
        method = method.upper()
        read_request = method in ("GET", "HEAD")
        if not read_request:
            kwargs.setdefault("allow_redirects", False)
        options = current_connection()
        attempts = retry_attempts if retry_attempts is not None else options.get("retry_attempts", 5)
        relay = options.get("relay")
        fresh_options = (CurlOpt.FRESH_CONNECT, CurlOpt.FORBID_REUSE)
        missing = object()
        previous_options = {key: self.session.curl_options.get(key, missing) for key in fresh_options}
        try:
            for attempt in range(attempts):
                if attempt:
                    self.session.curl_options.update({key: 1 for key in fresh_options})
                if relay:
                    relay.last_error = None
                    relay.last_error_stage = None
                    relay.last_http_status = None
                try:
                    if options.get("tls_fallback"):
                        self.session.impersonate = options["browser"]
                    response = self.session.request(method, url, **kwargs)
                except requests.RequestsError as error:
                    code = int(getattr(error, "code", 0) or 0)
                    certificate_error = code in (58, 60, 77, 82, 83, 90, 91, 98)
                    proxy_denied = bool(relay and relay.last_http_status in (400, 401, 403, 407))
                    before_send = code in (5, 6, 7, 35, 97) or bool(relay and relay.last_error_stage == "connect")
                    safe_write = before_send and urlsplit(url).scheme == "https" and kwargs.get("allow_redirects") is False
                    retryable = not certificate_error and not proxy_denied and (read_request or safe_write)
                    reason = f"{type(error).__name__}（curl {code}）"
                    if relay and relay.last_error:
                        reason += "，代理链 " + relay.last_error
                    detail = network_error_detail(error, options)
                    record(options.get("account"), options.get("target_email"), "network_error", "failed", reason,
                           endpoint=urlsplit(url).path, host=urlsplit(url).hostname, curl_code=code,
                           browser_template=options["browser"], error_detail=detail,
                           attempt=attempt + 1, max_attempts=attempts, request_sent=False if before_send else None,
                           proxy_row=options.get("proxy_row"))
                    if retryable and attempt + 1 < attempts:
                        if code == 35 and options.get("tls_fallback"):
                            options["tls_failures"] = options.get("tls_failures", 0) + 1
                            tried = options.setdefault("browser_templates_tried", [options["browser"]])
                            alternatives = [browser for browser in BROWSER_PRESETS if browser not in tried]
                            if options["tls_failures"] >= 2 and alternatives:
                                previous = options["browser"]
                                options["browser"] = alternatives[0]
                                tried.append(options["browser"])
                                options["tls_failures"] = 0
                                message = f"连续 TLS 握手失败，兼容模板由 {previous} 切换为 {options['browser']}"
                                options.get("progress", print)(message)
                                record(options.get("account"), options.get("target_email"), "browser_template", "retrying", message,
                                       previous_template=previous, browser_template=options["browser"], curl_code=code)
                        self._retry(method, url, reason, attempt, attempts, curl_code=code)
                        continue
                    status = "blocked" if certificate_error or proxy_denied else "failed"
                    if not read_request and not before_send:
                        status = "uncertain"
                    raise OperationError(
                        f"HTTP {method} {urlsplit(url).path} 连接失败。{reason}，已尝试 {attempt + 1} 次。",
                        status, curl_code=code, request_sent=False if before_send or certificate_error else None,
                    ) from error
                options["tls_failures"] = 0
                if response.status_code == 403:
                    details = rejected_response_details(response)
                    message = f"{method} {response_address(url)} 返回 HTTP 403"
                    if details["challenge_detected"]:
                        message += "，响应包含网页验证标记"
                    record(options.get("account"), options.get("target_email"), "http_response", "blocked", message,
                           endpoint=urlsplit(url).path, host=urlsplit(url).hostname, http_status=403,
                           proxy_row=options.get("proxy_row"), browser_template=options["browser"], **details)
                if read_request and response.status_code in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                    self._retry(method, url, f"HTTP {response.status_code}", attempt, attempts, response=response)
                    continue
                return response
        finally:
            for key, value in previous_options.items():
                if value is missing:
                    self.session.curl_options.pop(key, None)
                else:
                    self.session.curl_options[key] = value

    def _retry(self, method, url, reason, attempt, attempts, response=None, curl_code=None):
        delay = min(8, 2**attempt) + random.uniform(0, 0.5)
        retry_after = response.headers.get("Retry-After") if response is not None else None
        if retry_after:
            try:
                delay = max(delay, float(retry_after))
            except ValueError:
                try:
                    retry_date = parsedate_to_datetime(retry_after)
                    if retry_date.tzinfo is None:
                        retry_date = retry_date.replace(tzinfo=timezone.utc)
                    delay = max(delay, retry_date.timestamp() - time.time())
                except (ValueError, TypeError, OverflowError):
                    pass
        endpoint = urlsplit(url).path
        message = f"{method} {endpoint} {reason}，{delay:.1f} 秒后新建连接重试（第 {attempt + 2}/{attempts} 次）"
        options = current_connection()
        options.get("progress", print)(message)
        record(options.get("account"), options.get("target_email"), "network_retry", "retrying", message,
               endpoint=endpoint, http_method=method, next_attempt=attempt + 2, max_attempts=attempts,
               curl_code=curl_code, http_status=response.status_code if response is not None else None,
               host=urlsplit(url).hostname, browser_template=options["browser"], proxy_row=options.get("proxy_row"))
        while delay > 60:
            time.sleep(60)
            delay -= 60
        time.sleep(delay)

    def json(self, method, url, **kwargs):
        response = self.request(method, url, **kwargs)
        try:
            data = response.json()
        except ValueError as error:
            status = "blocked" if response.status_code in (403, 429) else "failed"
            if method != "GET" and response.status_code >= 500:
                status = "uncertain"
            location = response.headers.get("Location")
            destination = response_address(urljoin(url, location)) if location else None
            message = f"{method.upper()} {urlsplit(url).path} 返回非 JSON 内容（HTTP {response.status_code}）"
            if 300 <= response.status_code < 400:
                message += "，服务器要求跳转" + ("至 " + destination if destination else "，响应缺少 Location")
            elif response.status_code == 403:
                message += "，该请求被拒绝访问"
            record(current_connection().get("account"), current_connection().get("target_email"), "http_response", status, message,
                   endpoint=urlsplit(url).path, http_status=response.status_code, redirect_address=destination,
                   content_type=response.headers.get("Content-Type", "")[:100])
            raise OperationError(
                message + "。",
                status, response.status_code
            ) from error
        if not isinstance(data, dict):
            raise OperationError("接口返回结构与抓包不一致。", http_status=response.status_code)
        if not response.ok or data.get("error") or data.get("success") is False:
            reason = response_reason(data)
            status = "blocked" if response.status_code in (403, 429) else "failed"
            if "24" in reason or "eligible" in reason.lower() or "cooldown" in reason.lower():
                status = "blocked"
            if method != "GET" and response.status_code >= 500:
                status = "uncertain"
            raise OperationError(reason, status, response.status_code, retry_after=response.headers.get("Retry-After"))
        return data


def safe_auth_url(url):
    url = urljoin(AUTH, url)
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in ("auth.openai.com", "chatgpt.com"):
        raise OperationError("认证返回了未识别的跳转域名。", "blocked")
    return url


def login(email, password, secret):
    """Normal cookie/CSRF/password/TOTP/OAuth flow, entirely over HTTP."""
    http = HTTP()
    csrf = http.json("GET", CHATGPT + "/api/auth/csrf")["csrfToken"]
    sign_in = http.json(
        "POST",
        CHATGPT + "/api/auth/signin/openai",
        params={"prompt": "login", "screen_hint": "login_or_signup", "login_hint": email},
        data={"callbackUrl": CHATGPT + "/", "csrfToken": csrf, "json": "true"},
        headers={"Origin": CHATGPT, "Referer": CHATGPT + "/"},
    )
    page = http.request("GET", safe_auth_url(sign_in["url"]))
    if not page.ok:
        raise OperationError(f"认证页面访问被拒绝（HTTP {page.status_code}，GET {response_address(page.url)}），发生在提交密码与 2FA 之前。", "blocked", page.status_code)
    auth_page = parse_qs(urlsplit(page.url).query).get("auth_page", [""])[0]
    if not auth_page:
        raise OperationError("认证页面没有返回 auth_page。", "blocked")
    password_url = AUTH + "/log-in/password"
    http.request("GET", password_url, params={"auth_page": auth_page})
    headers = {
        "Origin": AUTH,
        "Referer": password_url + "?auth_page=" + auth_page,
        "openai-auth-page": auth_page,
    }
    result = http.json(
        "POST", AUTH + "/api/accounts/password/verify", json={"password": password}, headers=headers
    )
    auth_session = result.get("oai-client-auth-session", {})
    factors = [factor for factor in auth_session.get("mfa_factors", []) if factor.get("factor_type") == "totp"]
    authenticated_factor_id = None
    if factors:
        if not secret:
            raise OperationError("登录要求当前 2FA 密钥。", "blocked")
        challenge_url = safe_auth_url(result["continue_url"])
        challenge_page = http.request("GET", challenge_url)
        if not challenge_page.ok:
            raise OperationError("无法加载 2FA 验证会话。", "blocked", challenge_page.status_code)
        auth_page = parse_qs(urlsplit(challenge_page.url).query).get("auth_page", [auth_page])[0]
        headers.update({"Referer": challenge_page.url, "openai-auth-page": auth_page})
        factor = factors[0]
        http.json(
            "POST", AUTH + "/api/accounts/mfa/issue_challenge",
            json={"id": factor["id"], "type": "totp", "force_fresh_challenge": False}, headers=headers,
        )
        result = http.json(
            "POST", AUTH + "/api/accounts/mfa/verify",
            json={"id": factor["id"], "type": "totp", "code": fresh_totp(secret)}, headers=headers,
        )
        authenticated_factor_id = factor["id"]
    if result.get("method", "GET").upper() != "GET" or not result.get("continue_url"):
        raise OperationError("认证要求额外步骤，纯协议登录尚未完成。", "blocked")
    callback = http.request("GET", safe_auth_url(result["continue_url"]))
    if not callback.ok:
        raise OperationError("认证回调未成功。", "blocked", callback.status_code)
    session = http.json("GET", CHATGPT + "/api/auth/session")
    if not session.get("accessToken"):
        raise OperationError("登录未返回 accessToken，可能需要额外验证。", "blocked")
    actual_email = session.get("user", {}).get("email", "").lower()
    if actual_email != email.lower():
        raise OperationError("登录会话的邮箱与输入账号不一致。", "blocked")
    device_id = next((cookie.value for cookie in http.session.cookies.jar if cookie.name == "oai-did"), "")
    return {
        "access_token": session["accessToken"],
        "email": actual_email,
        "user_id": session["user"]["id"],
        "account_id": session.get("account", {}).get("id", ""),
        "device_id": device_id,
        "authenticated_factor_id": authenticated_factor_id,
        "obtained_at": timestamp(),
        "browser_template": current_connection()["browser"],
    }


class Backend(HTTP):
    def __init__(self, token):
        super().__init__()
        access_token = token["access_token"].strip()
        if access_token.lower().startswith("bearer "):
            access_token = access_token[7:]
        self.session.headers.update({
            "Authorization": "Bearer " + access_token,
            "Accept": "application/json",
            "Origin": CHATGPT,
            "Referer": CHATGPT + "/settings/account",
        })
        if token.get("account_id"):
            self.session.headers["chatgpt-account-id"] = token["account_id"]
        if token.get("device_id"):
            self.session.headers["oai-device-id"] = token["device_id"]
            self.session.headers["oai-did"] = token["device_id"]

    def get(self, path):
        return self.json("GET", CHATGPT + "/backend-api/" + path)

    def post(self, path, payload):
        return self.json("POST", CHATGPT + "/backend-api/" + path, json=payload)

    def logout_all(self):
        response = self.request("POST", CHATGPT + "/backend-api/accounts/logout_all")
        if not response.ok:
            raise OperationError("全部登出接口拒绝请求。", "blocked" if response.status_code in (401, 403, 429) else "uncertain", response.status_code)
        try:
            data = response.json()
        except ValueError as error:
            raise OperationError("全部登出接口返回内容与抓包不一致。", "uncertain", response.status_code) from error
        if data is not None and (not isinstance(data, dict) or data.get("error") or data.get("success") is False):
            raise OperationError("全部登出接口未确认成功。", "uncertain", response.status_code)


def load_token(path):
    text = Path(path).read_text(encoding="utf-8-sig").strip()
    return parse_token(text)


def parse_token(text):
    text = text.strip()
    token = json.loads(text) if text.startswith("{") else {"access_token": text}
    if not isinstance(token, dict):
        raise OperationError("AT 文件格式错误。")
    token["access_token"] = token.get("access_token") or token.get("accessToken")
    if not isinstance(token["access_token"], str) or not token["access_token"].strip():
        raise OperationError("AT 文件为空或缺少 access_token。")
    return token


def extract_mail_code(data, target_email):
    if data.get("code") in (601, "601"):
        return None
    status = data.get("code")
    if status not in (None, 0, 200, "0", "200"):
        raise OperationError("接码 API 返回错误。" + response_reason(data), "blocked")
    payload = data.get("data")
    if payload is None:
        return None
    if isinstance(payload, dict):
        returned_email = payload.get("email") or payload.get("mail")
        if returned_email and returned_email.lower() != target_email.lower():
            raise OperationError("接码 API 返回的邮箱与目的邮箱不一致。", "blocked")
        values = [payload.get(key) for key in ("code", "otp", "verification_code", "email_code", "content", "text", "body")]
    else:
        values = [payload]
    codes = set()
    for value in values:
        if isinstance(value, (str, int)):
            codes.update(re.findall(r"(?<!\d)\d{6}(?!\d)", str(value)))
    if len(codes) > 1:
        raise OperationError("接码 API 同时返回多个不同验证码，无法确定本次验证码。", "blocked")
    if not codes:
        raise OperationError("接码 API 返回了数据，但未能提取六位验证码。", "blocked")
    return codes.pop()


class Mailbox:
    def __init__(self, url, target_email):
        if urlsplit(url).scheme not in ("https", "http"):
            raise OperationError("接码 API 地址应为 HTTP 或 HTTPS 地址。")
        self.url = url
        self.target_email = target_email
        # A separate session prevents forwarding the ChatGPT AT to the mailbox API.
        self.http = HTTP(mailbox=True)

    def unavailable_before_change(self):
        try:
            response = self.http.request("GET", self.url, timeout=8, retry_attempts=1)
            data = response.json()
        except (OperationError, ValueError):
            return False
        if not isinstance(data, dict):
            return False
        return any(isinstance(details, dict) and details.get("code") in (602, "602")
                   for details in (data, data.get("error"), data.get("detail")))

    def latest(self):
        data = self.http.json("GET", self.url)
        return extract_mail_code(data, self.target_email)

    def wait(self, baseline=None, timeout=180, interval=5):
        deadline = time.monotonic() + timeout
        last_network_error = None
        while time.monotonic() < deadline:
            try:
                code = self.latest()
                last_network_error = None
            except OperationError as error:
                if error.status == "blocked":
                    raise
                last_network_error = error
                code = None
            if code and code != baseline:
                return code
            time.sleep(min(interval, max(0, deadline - time.monotonic())))
        reason = "等待目的邮箱验证码超时。"
        if last_network_error:
            reason += str(last_network_error)
        raise OperationError(reason, "timeout")
