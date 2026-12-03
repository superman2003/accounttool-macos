"""Durable destination mailbox allocation shared by desktop tool instances."""

import json
import secrets
import threading
from pathlib import Path

from protocol_common import OperationError, exclusive_run, load_json, save_json, timestamp


POOL_LABELS = {
    "available": "可用", "in_progress": "处理中", "used": "已使用",
    "linked": "已被绑定", "uncertain": "待确认", "attempted": "已尝试", "unavailable": "已剔除",
}
EXCLUDED_DESTINATIONS = ("linked", "unavailable")


def is_linked_email_error(reason):
    reason = reason.lower()
    return any(message in reason for message in (
        "email already linked to another account", "email_already_linked",
        "邮箱已被其他账号绑定",
    ))


def is_unavailable_mailbox(stage, status, email_changed, reason):
    return (
        stage in ("mailbox_preflight", "email_eligibility", "email_wait_code")
        and status == "blocked"
        and email_changed is False
        and "account is unavailable | 602" in reason.casefold()
    )


def outcome_pool_status(outcome):
    if outcome.get("ok") or outcome.get("email_changed") is True:
        return "used"
    if outcome.get("target_linked"):
        return "linked"
    if outcome.get("status") == "uncertain" or outcome.get("email_changed") is None:
        return "uncertain"
    if outcome.get("target_unavailable"):
        return "unavailable"
    return "attempted"


class TargetPool:
    def __init__(self, root):
        self.root = Path(root)
        self.path = self.root / "target_pool.json"
        self.lock_path = self.root / ".target_pool.lock"
        self._lock = threading.Lock()

    def _read(self):
        entries = load_json(self.path) if self.path.exists() else {}
        if not isinstance(entries, dict) or any(
            not isinstance(item, dict) or item.get("status") not in POOL_LABELS
            or item.get("email") != email
            for email, item in entries.items()
        ):
            raise OperationError("邮箱池记录格式错误，请检查 target_pool.json。", "blocked")
        self._merge_history(entries)
        return entries

    def _merge_history(self, entries):
        journal = self.root / "operations.jsonl"
        lines = journal.read_text(encoding="utf-8").splitlines() if journal.exists() else []
        history = []
        for line in lines:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and isinstance(event.get("target_email"), str) and event["target_email"]:
                history.append(event)
        for path in (self.root / "state").glob("*.json"):
            try:
                state = load_json(path)
            except (ValueError, OSError):
                continue
            if isinstance(state, dict) and isinstance(state.get("target_email"), str) and state["target_email"]:
                history.append({
                    **state, "account": state.get("original_email"),
                    "reason": state.get("last_error") or "已读取任务恢复记录",
                    "time": state.get("updated_at", ""),
                })
        for event in sorted(history, key=lambda item: item.get("time") or ""):
            stage = event.get("stage")
            status = event.get("status")
            if stage in ("network_retry", "network_error", "http_response", "browser_template") or status not in ("configured", "started", "failed", "blocked", "partial", "uncertain", "success", "already_complete"):
                continue
            email = event["target_email"].strip().lower()
            previous = entries.get(email, {})
            when = event.get("time") or ""
            reason = event.get("reason") or ""
            unavailable = is_unavailable_mailbox(stage, status, event.get("email_changed"), reason)
            if previous.get("updated_at", "") >= when:
                if (unavailable and previous.get("status") == "attempted"
                        and previous.get("account") == event.get("account")
                        and (previous.get("reason") or "").endswith(reason)):
                    previous["status"] = "unavailable"
                continue
            outcome = {
                "ok": status in ("success", "already_complete") and stage == "complete",
                "status": status, "email_changed": event.get("email_changed", False),
                "target_linked": stage in ("email_begin", "email_verify") and is_linked_email_error(reason),
                "target_unavailable": unavailable,
            }
            pool_status = outcome_pool_status(outcome)
            if previous.get("status") in ("used", "linked"):
                pool_status = previous["status"]
            elif previous.get("status") == "uncertain" and event.get("email_changed") is not False and pool_status != "used":
                pool_status = "uncertain"
            elif previous.get("status") == "unavailable" and pool_status != "used":
                continue
            entries[email] = {
                **previous, "email": email, "status": pool_status,
                "account": event.get("account") or previous.get("account", ""),
                "job_status": status, "reason": reason, "updated_at": when,
            }
        results = self.root / "success.txt"
        if results.exists():
            result_lines = results.read_text(encoding="utf-8-sig").splitlines()
            for email, item in entries.items():
                if any(line.startswith(email + "-") for line in result_lines):
                    item.update(status="used", job_status="success")

    def import_targets(self, targets):
        with self._lock, exclusive_run(self.lock_path, blocking=True):
            entries = self._read()
            for target in targets:
                email = target["email"]
                previous = entries.get(email, {})
                entries[email] = {
                    "email": email, "status": "available", "account": "", "reason": "",
                    "job_status": "", "updated_at": "", **previous,
                    "code_api": target["code_api"],
                }
            save_json(self.path, entries)

    def entries(self):
        return self._read()

    def plan(self, accounts):
        entries = self._read()
        originals = {account["email"] for account in accounts}
        available = [item for item in entries.values() if item["status"] == "available"
                     and item.get("code_api") and item["email"] not in originals]
        previous_targets = {}
        for item in sorted(entries.values(), key=lambda entry: entry.get("updated_at", "")):
            if item.get("account") in originals and item["status"] not in EXCLUDED_DESTINATIONS:
                if item["email"] in originals:
                    raise OperationError("原账号列表与已有任务的目的邮箱重叠，请先核对恢复任务。", "blocked")
                previous_targets[item["account"]] = item
        for account, target in previous_targets.items():
            if not target.get("code_api") and target.get("job_status") not in ("success", "already_complete"):
                raise OperationError(f"{account} 存在未完成任务，请导入已分配目的邮箱 {target['email']} 的接码 API 后恢复。", "blocked")
        needed = sum(account["email"] not in previous_targets for account in accounts)
        if len(available) < needed:
            raise OperationError(f"本轮还需 {needed} 个新目的邮箱，邮箱池仅有 {len(available)} 个可用，请补充目的邮箱。")
        selected = iter(secrets.SystemRandom().sample(available, needed))
        tasks = []
        for account in accounts:
            target = previous_targets.get(account["email"])
            if target is None:
                target = next(selected)
            tasks.append({
                "account": {key: account[key] for key in ("email", "password", "totp_secret")},
                "target": {"email": target["email"], "code_api": target.get("code_api", "")},
                "account_line": account["source_line"],
                "completed": target.get("job_status") in ("success", "already_complete") and target["status"] == "used",
            })
        return tasks

    def reserve(self, account, target):
        with self._lock, exclusive_run(self.lock_path, blocking=True):
            entries = self._read()
            entry = entries.get(target["email"])
            if entry is None or entry.get("code_api") != target["code_api"] or entry["status"] in EXCLUDED_DESTINATIONS or (
                entry["status"] != "available" and entry.get("account") != account
            ):
                raise OperationError("该目的邮箱已被占用，请重新校验抽取。", "busy")
            previous_status = entry["status"]
            entry.update(account=account, job_status="running", reason="正在处理该账号", updated_at=timestamp())
            if entry["status"] not in ("used", "uncertain"):
                entry["status"] = "in_progress"
            save_json(self.path, entries)
            return previous_status

    def finish(self, account, target, outcome):
        with self._lock, exclusive_run(self.lock_path, blocking=True):
            entries = self._read()
            entry = entries[target["email"]]
            if entry.get("account") != account:
                raise OperationError("邮箱池分配记录与当前账号不一致。", "uncertain")
            status = outcome_pool_status(outcome)
            if entry["status"] == "used":
                status = "used"
            entry.update(
                status=status, job_status="success" if outcome["ok"] else outcome["status"],
                reason="换绑与全部登出完成" if outcome["ok"] else outcome["reason"], updated_at=timestamp(),
            )
            save_json(self.path, entries)
            return status
