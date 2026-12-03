"""Program 1. Log in over HTTP and save a ChatGPT access token."""

import argparse
import getpass
from connection_options import load_settings, task_connection

from protocol_common import (
    ROOT, OperationError, atomic_write, exclusive_account, exclusive_run, login, normalize_secret,
    read_account, record, save_json,
)


def acquire_token(account, output=None, save_default_text=True):
    output = output or ROOT / "at.json"
    record(account["email"], None, "login", "started")
    token = login(account["email"], account["password"], account["totp_secret"])
    token["original_email"] = account["email"]
    save_json(output, token)
    if save_default_text:
        atomic_write(ROOT / "at.txt", token["access_token"] + "\n")
    record(account["email"], None, "login", "success", "密码、2FA 和登录回调均已验证。")
    return token


def main():
    parser = argparse.ArgumentParser(description="程序一：纯协议登录并保存 AT。")
    parser.add_argument("--input", help="原邮箱----密码----原2FA密钥 的 UTF-8 文件，或账号 JSON")
    parser.add_argument("--output", default=str(ROOT / "at.json"), help="AT 及账号信息的输出文件")
    args = parser.parse_args()
    account = {"email": ""}
    try:
        with exclusive_run():
            if args.input:
                account = read_account(args.input)
            else:
                account = {
                    "email": input("原邮箱：").strip().lower(),
                    "password": getpass.getpass("密码："),
                    "totp_secret": normalize_secret(getpass.getpass("原 2FA 密钥：")),
                }
            print("正在通过 HTTP 验证密码和 2FA……", flush=True)
            with exclusive_account(account["email"]), task_connection(load_settings(ROOT / "connection.json"), account=account["email"]) as connection:
                print("连接配置 " + connection["browser"] + " · " + connection["description"], flush=True)
                acquire_token(account, args.output)
            print(f"登录成功，AT 已保存至 {args.output}")
            return 0
    except (OperationError, OSError, ValueError, KeyError, KeyboardInterrupt) as error:
        status = getattr(error, "status", "failed")
        reason = "用户中断。" if isinstance(error, KeyboardInterrupt) else str(error)
        for key in ("password", "totp_secret"):
            if account.get(key):
                reason = reason.replace(account[key], "[已隐藏]")
        record(account["email"], None, "login", status, reason, http_status=getattr(error, "http_status", None))
        print("登录未完成。" + reason)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
