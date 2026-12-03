"""Derive per-account email-change cooldowns from recorded service responses."""

import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from math import ceil

from operation_history import ON_HOLD, iter_operations


DEFAULT_HOLD = timedelta(hours=2)
HOLD_STAGES = ("email_eligibility", "email_begin", "change_email_begin", "email_verify", "browser_email")
DURATION = re.compile(
    r"\b(?:for\s+|wait\s+)(\d{1,6})\s*(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?)\b"
    r"|\b(\d{1,6})[- ](second|minute|hour|day)\s+cooldown\b"
    r"|(\d{1,6})\s*(秒|分钟|小时|天)", re.I,
)
COOLDOWN = re.compile(r"\b(?:cooldown|on_hold)\b", re.I)
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "秒": 1, "分": 60, "小": 3600, "天": 86400}


def is_hold_reason(detail):
    return bool(ON_HOLD.search(detail) or COOLDOWN.search(detail))


def server_deadline(observed, retry_after):
    if not isinstance(retry_after, (str, int)) or isinstance(retry_after, bool):
        return observed
    try:
        value = str(retry_after).strip()
        if value.isdecimal():
            return observed + timedelta(seconds=int(value))
        when = parsedate_to_datetime(value)
        return when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when
    except (ValueError, TypeError, OverflowError):
        return observed


def hold_deadline(entry):
    if entry.get("stage") not in HOLD_STAGES or entry.get("status") not in ("blocked", "failed", "partial", "uncertain"):
        return None
    detail = " ".join(str(entry.get(field) or "") for field in ("reason", "error_code", "code"))
    if not is_hold_reason(detail):
        return None
    try:
        observed = datetime.fromisoformat(entry.get("time"))
        observed = observed.replace(tzinfo=timezone.utc) if observed.tzinfo is None else observed
        duration = DEFAULT_HOLD
        for match in DURATION.finditer(detail):
            number, unit = (value for value in match.groups() if value is not None)
            duration = max(duration, timedelta(seconds=int(number) * SECONDS[unit[0].lower()]))
        return max(observed + duration, server_deadline(observed, entry.get("retry_after")))
    except (ValueError, TypeError, OverflowError):
        return None


def email_hold_deadlines(path):
    holds = {}
    try:
        for entry in iter_operations(path):
            account = entry.get("account")
            if not isinstance(account, str) or not account.strip():
                continue
            deadline = hold_deadline(entry)
            if deadline is not None:
                key = account.strip().casefold()
                holds[key] = max(deadline, holds.get(key, deadline))
    except FileNotFoundError:
        pass
    return holds


def active_email_holds(path, *, now=None):
    now = datetime.now(timezone.utc) if now is None else now
    return {account: deadline for account, deadline in email_hold_deadlines(path).items() if deadline > now}


def hold_message(deadline):
    minutes = max(1, ceil((deadline - datetime.now(timezone.utc)).total_seconds() / 60))
    hours, minutes = divmod(minutes, 60)
    remaining = f"{hours} 小时 {minutes} 分钟" if hours else f"{minutes} 分钟"
    return f"On hold 冷却中，剩余约 {remaining}（{deadline.astimezone():%m-%d %H:%M} 恢复可用）"
