"""Read account outcomes and classify reported errors from the operation log."""

import json
import re
from collections import Counter


OUTCOME_STATUSES = ("blocked", "failed", "partial", "uncertain", "timeout", "success", "already_complete")
ON_HOLD = re.compile(r"\b(?:on[\s_-]*hold|(?:security|account|temporary)[\s_-]+hold)\b|安全暂缓|账号暂缓", re.I)
LINKED_EMAIL = re.compile(r"\bemail(?: address)?(?: is)?[\s_-]+already[\s_-]+linked\b|邮箱已被其他账号绑定", re.I)
REAUTH_REQUIRED = re.compile(r"\b(?:reauth_required|recent login required)\b", re.I)
REAUTH_LABEL = "需要重新登录"
HTTP_ERROR = re.compile(r"\bHTTP\s+([45][0-9]{2})\b", re.I)
NETWORK_ERROR = re.compile(r"\bcurl\s+[0-9]+\b|\bTLS\b|\bproxy\b|代理链|连接失败|网络错误|证书验证失败", re.I)
CONNECT_FAILURE = re.compile(r"\bcurl\s+(?:5|6|7|35|97)\b", re.I)
BEFORE_EMAIL_CHANGE = (
    "login", "connection", "token_check", "email_eligibility", "email_begin", "change_email_begin", "email_wait_code",
)
AFTER_EMAIL_CHANGE = (
    "email_confirmed", "mfa_inspect", "mfa_disable_old", "mfa_enroll", "mfa_activate",
    "verify_new_login", "logout_all", "logout_confirm", "complete",
)


def iter_operations(path):
    with path.open(encoding="utf-8-sig") as journal:
        for line in journal:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict):
                yield entry


def read_latest_outcomes(path, *, include_active=False):
    latest = {}
    statuses = (*OUTCOME_STATUSES, "started", "configured") if include_active else OUTCOME_STATUSES
    for entry in iter_operations(path):
        account = entry.get("account")
        stage = entry.get("stage")
        if not isinstance(account, str) or not account.strip() or not isinstance(stage, str):
            continue
        if entry.get("http_status") != 403 and (
            stage in ("http_response", "network_error") or entry.get("status") not in statuses
        ):
            continue
        key = account.strip().casefold()
        latest.pop(key, None)
        latest[key] = entry
    return list(reversed(latest.values()))


def http_error_category(entry, code):
    if code != "403":
        return f"HTTP {code}"

    changed = entry.get("email_changed")
    stage = entry.get("stage")
    if changed is True:
        return "HTTP 403（换绑后）"
    if changed is False:
        return "HTTP 403（换绑前）"
    if stage in AFTER_EMAIL_CHANGE:
        return "HTTP 403（换绑后）"
    if stage in BEFORE_EMAIL_CHANGE or (stage == "browser_email" and entry.get("status") == "blocked"):
        return "HTTP 403（换绑前）"
    return "HTTP 403（阶段待确认）"


def error_category(entry):
    status = entry.get("status")
    if status in ("success", "already_complete") or (
        entry.get("stage") == "browser_email" and entry.get("email_changed") is True and not entry.get("http_status")
    ):
        return None

    detail = " ".join(str(entry.get(field) or "") for field in ("reason", "error_detail", "error_code", "code"))
    if ON_HOLD.search(detail):
        return "On hold（暂缓）"
    if LINKED_EMAIL.search(detail):
        return "目的邮箱已绑定"
    if REAUTH_REQUIRED.search(detail):
        return REAUTH_LABEL

    http_status = str(entry.get("http_status", ""))
    if re.fullmatch(r"[45][0-9]{2}", http_status):
        return http_error_category(entry, http_status)
    if status == "timeout":
        return "等待超时"
    if entry.get("curl_code") or NETWORK_ERROR.search(detail):
        return "网络或代理连接失败"
    matched_status = HTTP_ERROR.search(detail)
    if matched_status:
        return http_error_category(entry, matched_status[1])
    return {
        "blocked": "其他请求受阻",
        "partial": "部分完成",
        "uncertain": "结果待确认",
    }.get(status, "其他失败")


def read_error_counts(path):
    try:
        outcomes = read_latest_outcomes(path)
    except FileNotFoundError:
        return Counter()
    return Counter(category for entry in outcomes if (category := error_category(entry)) is not None)


def can_reauthenticate_email_change(entry):
    return (
        entry.get("status") in ("failed", "blocked")
        and entry.get("stage") in ("email_eligibility", "email_begin", "change_email_begin")
        and entry.get("email_changed") is False
        and entry.get("http_status") != 429
        and error_category(entry) == REAUTH_LABEL
    )


def can_retry_connection(entry, target):
    if (entry.get("status") != "failed" or entry.get("stage") not in BEFORE_EMAIL_CHANGE
            or entry.get("stage") == "email_wait_code" or entry.get("email_changed") is True
            or entry.get("target_email") != target or entry.get("http_status") is not None):
        return False
    reason = entry.get("reason") or ""
    if not isinstance(reason, str) or HTTP_ERROR.search(reason) or error_category(entry) != "网络或代理连接失败":
        return False
    if entry.get("request_sent") is not None:
        return entry["request_sent"] is False
    return bool(CONNECT_FAILURE.search(reason))
