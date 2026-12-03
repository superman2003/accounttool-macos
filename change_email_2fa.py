"""Program 2. Change email and rotate TOTP using authenticated HTTP requests."""

import argparse
import getpass
import hashlib
import json
import time
import threading
from pathlib import Path
from connection_options import load_settings, task_connection
from email_hold import active_email_holds, hold_message
from operation_history import can_reauthenticate_email_change
from success_records import normalize_result_line, normalize_success_text

from protocol_common import (
    ROOT, Backend, Mailbox, OperationError, atomic_write, exclusive_account, exclusive_run, fresh_totp,
    load_json, load_token, login, normalize_secret, read_account, record, save_json,
    timestamp,
)


CLIENT_ID = "TdJIcbe16WoTHtN95nyywh5E4yOo6ItG"
_export_lock = threading.Lock()
STAGE_LABELS = {
    "email_eligibility": "检查邮箱换绑资格",
    "email_begin": "请求向目的邮箱发送验证码",
    "email_wait_code": "等待目的邮箱验证码",
    "email_verify": "提交目的邮箱验证码",
    "email_confirmed": "校验换绑后的账号会话",
    "mfa_inspect": "检查当前 2FA 状态",
    "mfa_disable_old": "关闭原 2FA",
    "mfa_enroll": "申请新 2FA 密钥",
    "mfa_activate": "激活新 2FA",
    "verify_new_login": "使用新邮箱和新 2FA 重新登录验证",
    "logout_all": "退出全部登录会话",
    "logout_confirm": "确认登录会话已失效",
}


def require_success(data):
    if data.get("success") is not True:
        raise OperationError("接口未明确确认操作成功。", "uncertain")


class ChangeJob:
    def __init__(self, token, target, password, output, timeout=180, old_secret=None, client_id=CLIENT_ID, token_path=None, progress=None):
        self.token = token
        self.target = target
        self.password = password
        self.output = Path(output)
        self.timeout = timeout
        self.old_secret = old_secret
        self.client_id = client_id
        self.progress = progress if progress is not None else print
        self.token_path = Path(token_path) if token_path else None
        self.original = token.get("original_email") or token.get("email")
        self.api = Backend(token)
        self.mail = Mailbox(target["code_api"], target["email"])
        self.state = {}
        self.state_path = None

    def save(self, **updates):
        self.state.update(updates)
        self.state["updated_at"] = timestamp()
        save_json(self.state_path, self.state)

    def stage(self, stage, **updates):
        self.save(stage=stage, **updates)
        record(
            self.original, self.target["email"], stage, "started",
            email_changed=self.state["email_changed"], mfa_rotated=self.state["mfa_rotated"],
            totp_state=self.state["totp_state"],
            sessions_revoked=self.state.get("sessions_revoked", False),
        )
        self.progress(STAGE_LABELS.get(stage, stage))

    def replace_token(self, refreshed):
        expected_user_id = self.state.get("user_id") or self.token.get("user_id")
        if expected_user_id and refreshed["user_id"] != expected_user_id:
            raise OperationError("重新登录的账号 ID 与原账号不一致。", "blocked")
        refreshed["original_email"] = self.original
        if self.token_path:
            previous = self.token_path.read_text(encoding="utf-8-sig").lstrip()
            if previous.startswith("{"):
                save_json(self.token_path, refreshed)
            else:
                atomic_write(self.token_path, refreshed["access_token"] + "\n")
            if self.token_path.resolve() == (ROOT / "at.json").resolve():
                atomic_write(ROOT / "at.txt", refreshed["access_token"] + "\n")
        self.token = refreshed
        self.api = Backend(refreshed)

    def identity(self):
        user = self.api.get("me")
        if self.token.get("user_id") and user.get("id") != self.token["user_id"]:
            raise OperationError("AT 对应的账号 ID 与登录记录不一致。", "blocked")
        if self.state.get("user_id") and user.get("id") != self.state["user_id"]:
            raise OperationError("AT 与恢复记录属于不同账号。", "blocked")
        return user

    def initialize(self):
        if self.original:
            self.load_state()
        try:
            user = self.identity()
        except OperationError as error:
            if error.http_status != 401 or not self.original:
                raise
            email = self.target["email"] if self.state.get("email_changed") else self.original
            secret = self.state.get("enrollment", {}).get("secret") or self.old_secret
            refreshed = login(email, self.password, secret)
            self.replace_token(refreshed)
            user = self.identity()
        if not self.original:
            self.original = user["email"].lower()
            self.load_state()
        if self.state.get("user_id") and self.state["user_id"] != user["id"]:
            raise OperationError("恢复记录对应其他账号。", "blocked")
        if not self.state:
            self.state = {
                "original_email": self.original, "target_email": self.target["email"],
                "user_id": user["id"], "email_changed": False, "mfa_rotated": False,
                "totp_state": "original", "stage": "initialized", "status": "started",
            }
        self.state.setdefault("sessions_revoked", False)
        self.state.setdefault("credentials_verified", bool(self.state.get("result_line")))
        current_email = user["email"].lower()
        if current_email not in (self.original, self.target["email"]):
            raise OperationError("AT 的当前邮箱与原邮箱、目的邮箱均不匹配。", "blocked")
        if current_email == self.target["email"]:
            if self.original == current_email and not self.state.get("email_changed"):
                raise OperationError("目的邮箱与当前邮箱相同，请检查输入。", "blocked")
            self.state["email_changed"] = True
        elif self.state.get("email_changed") is True:
            raise OperationError("服务器当前邮箱与已换绑记录不一致。", "uncertain")
        else:
            self.state["email_changed"] = False
        self.save()
        return user

    def load_state(self):
        key = hashlib.sha256((self.original + "\n" + self.target["email"]).encode()).hexdigest()[:24]
        self.state_path = ROOT / "state" / (key + ".json")
        if self.state_path.exists():
            self.state = load_json(self.state_path)

    def reauthenticate_email_change(self):
        self.progress("官网要求近期登录验证，正在使用原邮箱、密码和原 2FA 重新登录")
        self.replace_token(login(self.original, self.password, self.old_secret))
        self.progress("重新登录成功，重新检查邮箱换绑资格")

    def change_email(self):
        if self.state["email_changed"]:
            return
        self.stage("email_eligibility")
        eligibility = self.api.get("accounts/change_email/eligibility")
        if eligibility.get("eligible") is not True:
            raise OperationError("账号当前不能换绑邮箱。" + json.dumps(eligibility, ensure_ascii=False), "blocked")
        baseline = self.mail.latest()
        self.stage("email_begin", previous_mail_code=baseline)
        result = self.api.post("accounts/change_email/begin", {
            "email": self.target["email"], "auth0_client_id": self.client_id,
        })
        require_success(result)
        self.stage("email_wait_code")
        code = self.mail.wait(baseline, self.timeout)
        self.stage("email_verify", email_changed=None)
        try:
            result = self.api.post("accounts/change_email/verify", {"email": self.target["email"], "code": code})
            require_success(result)
        except OperationError as error:
            if error.request_sent is False:
                self.save(email_changed=False)
            if error.status != "uncertain":
                raise
            self.progress("换绑响应中断，正在查询当前邮箱……")
            if self.identity().get("email", "").lower() != self.target["email"]:
                raise error
        self.save(email_changed=True)

    def ensure_target_session(self):
        try:
            user = self.identity()
        except OperationError as error:
            if error.http_status != 401 or not self.old_secret:
                raise
            refreshed = login(self.target["email"], self.password, self.old_secret)
            self.replace_token(refreshed)
            user = self.identity()
        if user.get("email", "").lower() != self.target["email"]:
            raise OperationError("服务端尚未确认目的邮箱，邮箱状态需要复核。", "uncertain")

    def rotate_totp(self):
        self.stage("mfa_inspect")
        info = self.api.get("accounts/mfa_info")
        factors = info.get("factors", {}).get("totp", [])
        active_ids = {factor["id"] for factor in factors}
        new_factor_id = self.state.get("enrollment", {}).get("factor", {}).get("id")
        if new_factor_id and new_factor_id in active_ids:
            self.save(mfa_rotated=True, totp_state="new_active")
            return
        if self.state.get("mfa_rotated") is True:
            raise OperationError("服务器的 2FA 状态与已完成记录不一致。", "uncertain")
        old_factor_id = self.state.get("old_factor_id") or self.token.get("authenticated_factor_id")
        if len(factors) > 1 and old_factor_id not in active_ids:
            raise OperationError("账号存在多个 TOTP 因子，无法确定原 2FA 对应的因子。", "blocked")
        if not old_factor_id and factors:
            old_factor_id = factors[0]["id"]
        if old_factor_id in active_ids:
            self.stage("mfa_disable_old", old_factor_id=old_factor_id, totp_state="unknown")
            try:
                self.api.post("accounts/mfa/user/disable_in_house", {"factor_id": old_factor_id})
            except OperationError as error:
                if error.request_sent is False:
                    self.save(totp_state="original")
                if error.status != "uncertain":
                    raise
                self.progress("旧 2FA 关闭响应中断，正在查询因子状态……")
            remaining = self.api.get("accounts/mfa_info").get("factors", {}).get("totp", [])
            if old_factor_id in {factor["id"] for factor in remaining}:
                raise OperationError("服务端仍返回旧 2FA 因子，停在当前步骤。", "uncertain")
            self.save(totp_state="disabled")
        if not self.state.get("enrollment"):
            self.stage("mfa_enroll", totp_state="disabled")
            enrollment = self.api.post("accounts/mfa/enroll", {"factor_type": "totp", "source": "settings"})
            if not all(enrollment.get(key) for key in ("secret", "session_id", "factor")):
                raise OperationError("新 2FA 注册返回字段不完整。", "uncertain")
            enrollment["secret"] = normalize_secret(enrollment["secret"])
            # Persist the new secret and enrollment session before activation.
            self.save(enrollment=enrollment)
        enrollment = self.state["enrollment"]
        self.stage("mfa_activate", mfa_rotated=None, totp_state="unknown")
        try:
            result = self.api.post("accounts/mfa/user/activate_enrollment", {
                "factor_type": "totp", "session_id": enrollment["session_id"],
                "code": fresh_totp(enrollment["secret"]), "source": "settings",
            })
            require_success(result)
        except OperationError as error:
            if error.request_sent is False:
                self.save(mfa_rotated=False, totp_state="disabled")
            if error.status != "uncertain":
                raise
            self.progress("新 2FA 激活响应中断，正在查询新因子……")
            active = self.api.get("accounts/mfa_info").get("factors", {}).get("totp", [])
            if enrollment["factor"]["id"] not in {factor["id"] for factor in active}:
                raise error
        self.save(
            mfa_rotated=True, totp_state="new_active",
            current_credentials="----".join((self.target["email"], self.password, enrollment["secret"])),
        )
        active = self.api.get("accounts/mfa_info").get("factors", {}).get("totp", [])
        if enrollment["factor"]["id"] not in {factor["id"] for factor in active}:
            raise OperationError("激活接口返回成功，但未查询到新 2FA 因子。", "uncertain")

    def export(self):
        line = normalize_result_line(self.state["result_line"], self.target["email"])
        if line != self.state["result_line"]:
            self.state["result_line"] = line
            if self.state_path is not None:
                self.save()
        self.output.parent.mkdir(parents=True, exist_ok=True)
        with _export_lock, exclusive_run(self.output.with_name(self.output.name + ".lock"), blocking=True):
            previous = self.output.read_text(encoding="utf-8-sig") if self.output.exists() else ""
            converted = normalize_success_text(previous, (self.target["email"],))
            existing = converted.splitlines()
            if line not in existing:
                atomic_write(self.output, "\n".join(existing + [line]) + "\n")
            elif converted != previous:
                atomic_write(self.output, converted)

    def logout_all(self):
        self.stage("logout_all", sessions_revoked=None)
        try:
            self.api.logout_all()
        except OperationError as error:
            if error.request_sent is False:
                self.save(sessions_revoked=False)
            raise
        self.save(logout_accepted=True)
        self.stage("logout_confirm")
        for attempt in range(6):
            try:
                sessions = self.api.get("accounts/sessions")
            except OperationError as error:
                if error.http_status != 401:
                    raise
                break
            if sessions.get("devices") == []:
                break
            if attempt == 5:
                raise OperationError("服务端已接受全部登出请求，会话失效状态仍待确认。", "uncertain")
            self.progress("等待服务端更新会话状态……")
            time.sleep(2)
        self.save(sessions_revoked=True)
        self.token.update(sessions_revoked=True, logged_out_at=timestamp())
        if self.token_path:
            previous = self.token_path.read_text(encoding="utf-8-sig").lstrip()
            if previous.startswith("{"):
                save_json(self.token_path, self.token)

    def run(self):
        known_original = bool(self.original)
        if known_original:
            self.check_email_hold()
        if self.original:
            self.load_state()
        if self.state.get("status") == "success" and self.state.get("sessions_revoked") and self.token.get("sessions_revoked"):
            self.export()
            record(self.original, self.target["email"], "complete", "already_complete", "换绑与全部登出已完成，已读取保存的结果。", email_changed=True, mfa_rotated=True, sessions_revoked=True)
            return
        self.initialize()
        if not known_original:
            self.check_email_hold()
        if not self.state["credentials_verified"]:
            can_login = bool(self.original and self.password and self.old_secret)
            reauthenticated = can_login and can_reauthenticate_email_change({
                **self.state, "reason": self.state.get("last_error"),
                "http_status": self.state.get("last_http_status"),
            })
            if reauthenticated:
                self.reauthenticate_email_change()
                self.initialize()
            try:
                self.change_email()
            except OperationError as error:
                if not can_login or reauthenticated or not can_reauthenticate_email_change({
                    **self.state, "status": error.status, "reason": str(error),
                    "http_status": error.http_status,
                }):
                    raise
                self.reauthenticate_email_change()
                self.initialize()
                self.change_email()
            self.stage("email_confirmed")
            self.ensure_target_session()
            self.rotate_totp()
            self.stage("verify_new_login")
            secret = self.state["enrollment"]["secret"]
            verified = login(self.target["email"], self.password, secret)
            if verified["user_id"] != self.state["user_id"]:
                raise OperationError("最终登录验证的账号 ID 与原账号不一致。", "blocked")
            if verified.get("authenticated_factor_id") != self.state["enrollment"]["factor"]["id"]:
                raise OperationError("最终登录未确认使用新 2FA 因子。", "uncertain")
            self.replace_token(verified)
            result_line = "----".join((self.target["email"], self.password, secret))
            self.save(credentials_verified=True, result_line=result_line)
        elif self.state.get("status") != "success":
            secret = (self.state.get("enrollment") or {}).get("secret")
            if secret:
                fields = (self.target["email"], self.password, secret)
                if self.state.get("result_line") == "-".join(fields):
                    self.save(result_line="----".join(fields))
        self.logout_all()
        self.save(status="success", stage="complete", last_error=None)
        self.export()
        record(self.original, self.target["email"], "complete", "success", "新凭据登录验证通过，全部登录会话已登出。", email_changed=True, mfa_rotated=True, totp_state="new_active", sessions_revoked=True)

    def check_email_hold(self):
        if self.original:
            deadline = active_email_holds(ROOT / "operations.jsonl").get(self.original.strip().casefold())
            if deadline is not None:
                raise OperationError(hold_message(deadline), "cooldown")

    def failure(self, error):
        if getattr(error, "status", None) == "cooldown":
            return str(error)
        reason = "用户中断。" if isinstance(error, KeyboardInterrupt) else str(error)
        for secret in (self.password, self.old_secret, self.token.get("access_token"), self.state.get("enrollment", {}).get("secret")):
            if secret:
                reason = reason.replace(secret, "[已隐藏]")
        status = getattr(error, "status", "failed")
        if self.state.get("email_changed") is True or self.state.get("totp_state") in ("disabled", "new_active"):
            status = "partial"
        if self.state_path and self.state.get("user_id"):
            self.save(status=status, last_error=reason, last_http_status=getattr(error, "http_status", None))
        record(
            self.original, self.target["email"], self.state.get("stage", "token_check"), status, reason,
            email_changed=self.state.get("email_changed", False), mfa_rotated=self.state.get("mfa_rotated", False),
            totp_state=self.state.get("totp_state", "original"), http_status=getattr(error, "http_status", None),
            curl_code=getattr(error, "curl_code", None), request_sent=getattr(error, "request_sent", None),
            retry_after=getattr(error, "retry_after", None),
            sessions_revoked=self.state.get("sessions_revoked", False),
        )
        return reason


def main():
    parser = argparse.ArgumentParser(description="程序二：读取 AT，纯协议换绑邮箱、更新 2FA 并保存结果。")
    parser.add_argument("--token", default=str(ROOT / "at.json"), help="AT JSON 文件或纯文本 AT 文件")
    parser.add_argument("--target", default=str(ROOT / "target.json"), help="包含 email、code_api 的目的邮箱 JSON 文件")
    parser.add_argument("--account", help="原账号文件，用于结果中的原密码及必要时重新登录")
    parser.add_argument("--output", default=str(ROOT / "success.txt"))
    parser.add_argument("--code-timeout", type=int, default=180)
    parser.add_argument("--client-id", default=CLIENT_ID, help="换绑接口要求的客户端 ID，默认值取自 HAR")
    args = parser.parse_args()
    job = None
    try:
        with exclusive_run():
            token = load_token(args.token)
            target = load_json(args.target)
            target["email"] = target["email"].strip().lower()
            if not target["email"] or not target.get("code_api") or args.code_timeout <= 0:
                raise OperationError("目的邮箱、接码 API 和等待时长不能为空。")
            account = read_account(args.account) if args.account else None
            password = account["password"] if account else getpass.getpass("原密码（用于保存结果和最终验证）：")
            if account:
                if token.get("original_email") and token["original_email"] != account["email"]:
                    raise OperationError("账号文件与 AT 文件的原邮箱不一致。", "blocked")
                token["original_email"] = account["email"]
            with exclusive_account(token.get("original_email") or token.get("email") or "unknown"), task_connection(load_settings(ROOT / "connection.json"), account=token.get("original_email") or token.get("email"), target_email=target["email"]) as connection:
                print("连接配置 " + connection["browser"] + " · " + connection["description"], flush=True)
                job = ChangeJob(token, target, password, args.output, args.code_timeout, account["totp_secret"] if account else None, args.client_id, args.token)
                print("正在校验 AT 与本地进度……", flush=True)
                job.run()
            print(f"全部成功，结果已保存至 {args.output}")
            return 0
    except (OperationError, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt) as error:
        reason = job.failure(error) if job else str(error)
        if job is None:
            record(None, None, "input", getattr(error, "status", "failed"), reason)
        print("操作未全部完成。" + reason)
        if job and job.state_path and job.state_path.exists():
            print(f"实际进度及恢复信息已保存至 {job.state_path}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
