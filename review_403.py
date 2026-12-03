"""Review accounts whose latest recorded operation returned HTTP 403."""

import argparse
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

from operation_history import read_latest_outcomes


ROOT = Path(__file__).resolve().parent
OFFICIAL_SITE = "https://chatgpt.com/"
STAGE_LABELS = {
    "login": "登录",
    "http_response": "HTTP 响应",
    "browser_email": "浏览器换绑",
    "token_check": "校验会话",
    "email_eligibility": "检查邮箱是否可换绑",
    "email_begin": "请求发送邮箱验证码",
    "email_verify": "提交邮箱验证码",
    "email_confirmed": "校验换绑后的会话",
    "mfa_inspect": "检查 2FA",
    "mfa_disable_old": "关闭原 2FA",
    "mfa_enroll": "申请新 2FA",
    "mfa_activate": "激活新 2FA",
    "verify_new_login": "验证换绑后的登录",
    "logout_all": "退出全部会话",
    "logout_confirm": "确认全部退出",
}


def read_latest_403(path):
    return [entry for entry in read_latest_outcomes(path) if entry.get("http_status") == 403]


def can_change_in_browser(entry):
    return entry.get("http_status") == 403 and entry.get("email_changed") is not True and entry.get("stage") != "browser_email"


def local_time(value):
    try:
        return datetime.fromisoformat(value).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return "—"


def show_window(path, *, parent=None, on_change=None, status=None):
    window = tk.Toplevel(parent) if parent is not None else tk.Tk()
    if parent is not None:
        window.transient(parent)
    window.title("HTTP 403 账号核查")
    window.geometry("860x460")
    window.minsize(740, 350)
    panel = ttk.Frame(window, padding=16)
    panel.pack(fill="both", expand=True)

    controls = ttk.Frame(panel)
    controls.pack(fill="x", pady=(0, 12))
    count = tk.StringVar(window)
    ttk.Label(controls, textvariable=count).pack(side="left")
    table = ttk.Frame(panel)
    table.pack(fill="both", expand=True)
    columns = ("account", "time", "stage", "email")
    tree = ttk.Treeview(table, columns=columns, show="headings", selectmode="browse")
    for column, title, width in zip(columns, ("原账号", "本地时间", "受阻阶段", "换绑状态"), (240, 165, 190, 100)):
        tree.heading(column, text=title)
        tree.column(column, width=width, stretch=column == "account")
    tree.pack(side="left", fill="both", expand=True)
    scroll = ttk.Scrollbar(table, orient="vertical", command=tree.yview)
    scroll.pack(side="right", fill="y")
    tree.configure(yscrollcommand=scroll.set)
    rows = {}

    def open_site():
        if not tree.selection():
            return
        try:
            opened = webbrowser.open(OFFICIAL_SITE, new=2)
        except OSError:
            opened = False
        if not opened:
            messagebox.showerror("浏览器启动失败", f"请在浏览器打开 {OFFICIAL_SITE}", parent=window)

    def update_button(event=None):
        selected = tree.selection()
        enabled = selected and (on_change is None or can_change_in_browser(rows.get(selected[0], {})))
        launch.configure(state="normal" if enabled else "disabled")

    def change_selected():
        selected = tree.selection()
        if selected and can_change_in_browser(rows.get(selected[0], {})):
            on_change(rows[selected[0]], window)

    def refresh():
        tree.delete(*tree.get_children())
        rows.clear()
        update_button()
        try:
            entries = read_latest_403(path)
        except FileNotFoundError:
            entries = []
        except (OSError, UnicodeError) as error:
            count.set("无法读取操作记录")
            messagebox.showerror("读取失败", str(error), parent=window)
            return
        count.set(f"最新结果为 HTTP 403 的账号共 {len(entries)} 个")
        for entry in entries:
            email_changed = entry.get("email_changed")
            email_status = "已换绑" if email_changed is True else "未确认"
            stage = entry["stage"]
            row = tree.insert("", "end", values=(
                entry["account"], local_time(entry.get("time")), STAGE_LABELS.get(stage, stage), email_status,
            ))
            rows[row] = entry

    launch = ttk.Button(controls, text="浏览器换绑" if on_change else "打开 ChatGPT 官网",
                        command=change_selected if on_change else open_site, state="disabled")
    launch.pack(side="right")
    ttk.Button(controls, text="刷新", command=refresh).pack(side="right", padx=8)
    tree.bind("<<TreeviewSelect>>", update_button)
    window.bind("<<Refresh403Review>>", lambda event: refresh())
    if status is not None:
        ttk.Label(panel, textvariable=status, wraplength=680).pack(anchor="w", pady=(8, 0))
    ttk.Label(panel, text=f"来源  {path}").pack(anchor="w", pady=(8, 0))
    refresh()
    if parent is None:
        window.mainloop()
    return window


def main():
    default_log = ROOT / "dist" / "operations.jsonl"
    if not default_log.exists():
        default_log = ROOT / "operations.jsonl"
    parser = argparse.ArgumentParser(description="筛选最近一次操作返回 HTTP 403 的账号")
    parser.add_argument("--log", type=Path, default=default_log, help="操作记录文件路径")
    parser.add_argument("--summary", action="store_true", help="仅输出汇总数量")
    args = parser.parse_args()
    if args.summary:
        try:
            entries = read_latest_403(args.log)
        except (OSError, UnicodeError) as error:
            parser.exit(1, f"读取操作记录失败：{error}\n")
        print(f"最新结果为 HTTP 403 的账号共 {len(entries)} 个")
        print(f"其中记录显示邮箱已换绑的账号有 {sum(entry.get('email_changed') is True for entry in entries)} 个")
        return
    show_window(args.log)


if __name__ == "__main__":
    main()
