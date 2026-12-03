"""Windows desktop entry point for the HTTP account utilities."""

import json
import hashlib
import os
import queue
import sys
import threading
import tkinter as tk
import customtkinter as ctk
from PIL import Image
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from change_email_2fa import ChangeJob, STAGE_LABELS
from batch_import import parse_account_list, parse_target_list
from batch_history import BatchHistory, batch_counts
from browser_email import ADDRESS, BrowserChangeError, change_in_edge
from email_hold import active_email_holds, email_hold_deadlines, hold_deadline, hold_message, is_hold_reason
from input_draft import DraftError, delete_draft, load_draft, save_draft
from operation_history import (
    REAUTH_LABEL, can_reauthenticate_email_change, can_retry_connection, error_category,
    read_error_counts, read_latest_outcomes,
)
from success_records import migrate_success_records, normalize_success_text
from review_403 import can_change_in_browser, read_latest_403, show_window as show_403_window
from target_pool import EXCLUDED_DESTINATIONS, POOL_LABELS, TargetPool, is_linked_email_error, is_unavailable_mailbox
from login_get_at import acquire_token
from connection_options import BROWSER_PRESETS, DEFAULT_SETTINGS, detect_local_proxy, load_settings, normalize_proxy, task_connection, validate_settings
from protocol_common import (
    ROOT, Mailbox, OperationError, exclusive_account, exclusive_run, load_json, normalize_secret, parse_token,
    read_account, record, save_json, split_account_fields,
)


COLORS = {
    "background": "#F4F5F7",
    "surface": "#FFFFFF",
    "text": "#202833",
    "muted": "#74808D",
    "accent": "#16866B",
    "accent_hover": "#106B55",
    "border": "#E5E8ED",
    "error": "#B43F42",
}
RESOURCE_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
APP_ICON = RESOURCE_ROOT / "assets" / "account_tool.ico"
STATUS_LABELS = {
    "started": "开始",
    "success": "成功",
    "already_complete": "已完成",
    "blocked": "请求受阻",
    "failed": "失败",
    "partial": "部分完成",
    "uncertain": "待确认",
    "timeout": "超时",
    "busy": "正在占用",
    "configured": "已配置",
    "retrying": "重试中",
    "cooldown": "冷却中",
}


def parse_pasted_fields(text):
    """Accept the credential/target delimiters used in the supplied account lines."""
    fields = text.strip().split("----")
    if len(fields) == 4:
        middle = fields[2].rsplit(None, 1)
        if len(middle) != 2:
            raise OperationError("原 2FA 与目的邮箱之间需要空格或换行。")
        fields = fields[:2] + middle + fields[3:]
    if len(fields) == 2:
        return {"target_email": fields[0].strip(), "code_api": fields[1].strip()}
    if len(fields) not in (3, 5):
        raise OperationError("请粘贴 原邮箱----密码----2FA密钥，或 目的邮箱----接码API。")
    # A trailing password hyphen belongs before the rightmost delimiter.
    if len(fields) == 3:
        fields = list(split_account_fields(text))
    elif fields[2].startswith("-"):
        boundary_hyphens = len(fields[2]) - len(fields[2].lstrip("-"))
        fields[1] += "-" * boundary_hyphens
        fields[2] = fields[2][boundary_hyphens:]
    result = {
        "email": fields[0].strip(),
        "password": fields[1],
        "totp_secret": fields[2].strip(),
    }
    if len(fields) == 5:
        result.update(target_email=fields[3].strip(), code_api=fields[4].strip())
    return result


def mask_message(message, secrets):
    for secret in secrets:
        if secret:
            message = message.replace(secret, "[已隐藏]")
    return message


def batch_count_text(rows):
    counts = batch_counts(rows)
    text = f"总数 {counts['total']} 组 · 成功 {counts['success']} 组 · 失败 {counts['failed']} 组 · 待执行 {counts['pending']} 组"
    if counts["running"]:
        text += f" · 执行中 {counts['running']} 组"
    if counts["cooldown"]:
        text += f" · 冷却中 {counts['cooldown']} 组"
    return text


class AccountTool(ctk.CTk):
    def __init__(self):
        ctk.set_appearance_mode("light")
        super().__init__()
        if os.name == "nt" and APP_ICON.exists():
            self.iconbitmap(str(APP_ICON))
        self.title("账号换绑工具")
        window_scale = self._get_window_scaling()
        width = min(1320, int(self.winfo_screenwidth() / window_scale) - 60)
        height = min(900, int(self.winfo_screenheight() / window_scale) - 90)
        self.geometry(f"{width}x{height}")
        self.minsize(min(1000, width), min(720, height))
        self.configure(fg_color=COLORS["background"])
        self.events = queue.Queue()
        self.busy = False
        self._closing = False
        self.draft_path = ROOT / "input_draft.dat"
        self.draft_save_id = None
        self.draft_suspended = True
        self.worker = None
        self.batch_stop = threading.Event()
        self.browser_cancel = threading.Event()
        self.browser_review = None
        self.error_stats_dialog = None
        self.browser_status = tk.StringVar(self, value="选择账号后启动 Edge。关闭浏览器可停止任务。")
        self.batch_tasks = []
        self.batch_snapshot = None
        self.batch_states = []
        self.batch_history = BatchHistory(ROOT)
        self.current_batch = None
        self.result_batches = []
        self.success_text = ""
        self.visible_results = []
        self.result_scope = tk.StringVar(self, value="全部批次")
        self.batch_name = tk.StringVar(self, value="")
        self.target_pool = TargetPool(ROOT)
        self.batch_settings = {"workers": 1, "proxies": ""}
        batch_settings_path = ROOT / "batch_options.json"
        if batch_settings_path.exists():
            try:
                saved = load_json(batch_settings_path)
                if isinstance(saved, dict):
                    self.batch_settings.update({key: saved[key] for key in self.batch_settings if key in saved})
            except (OSError, ValueError):
                pass
        self.form_controls = []
        self.token_info = None
        self.fields = {name: tk.StringVar(self) for name in (
            "email", "password", "totp_secret", "target_email", "code_api", "token", "paste",
        )}
        self.mode = tk.StringVar(self, value="account")
        self.reveal = tk.BooleanVar(self, value=False)
        self.timeout = tk.StringVar(self, value="180")
        self.status = tk.StringVar(self, value="就绪")
        self.result_note = tk.StringVar(self, value="")
        self.connection_note = tk.StringVar(self)
        settings_error = None
        try:
            self.connection_settings = load_settings(ROOT / "connection.json")
        except (OSError, ValueError) as error:
            self.connection_settings = dict(DEFAULT_SETTINGS)
            settings_error = str(error)
        self._styles()
        self._build()
        self._enable_keyboard_buttons(self)
        self._bind_edit_menu()
        try:
            files, _ = migrate_success_records(ROOT)
            if files:
                self._append_log("已将历史成功记录转为四个短横线分隔，原文件已备份。")
        except (OSError, OperationError, ValueError) as error:
            self._append_log(f"历史成功记录格式转换暂缓（{type(error).__name__}）。", "error")
        self._restore_draft()
        self.draft_suspended = False
        for field in (*self.fields.values(), self.mode, self.timeout):
            field.trace_add("write", self._schedule_draft_save)
        self._mode_changed()
        self.refresh_history()
        self._update_connection_note()
        if settings_error:
            self._append_log("连接配置读取失败，已载入默认配置。" + settings_error)
        self.poll_id = self.after(100, self._drain_events)
        self.after(15000, self._poll_email_holds)

    def destroy(self):
        if self.draft_save_id is not None:
            self.after_cancel(self.draft_save_id)
            self._save_draft()
        self._closing = True
        self.browser_cancel.set()
        self.progress_bar.stop()
        for callback in self.tk.call("after", "info"):
            # Each widget releases its own registered callback commands on destroy.
            self.tk.call("after", "cancel", callback)
        self.update_idletasks()
        super().destroy()

    def _styles(self):
        self.option_add("*Font", ("Microsoft YaHei UI", 10))
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10), foreground=COLORS["text"])
        style.configure("TFrame", background=COLORS["background"])
        style.configure("TNotebook", background=COLORS["background"], borderwidth=0)
        style.layout("App.TNotebook.Tab", [])
        style.configure("Horizontal.TProgressbar", background="#459F84", troughcolor="#293C46", borderwidth=0, thickness=3)
        style.configure("Treeview", rowheight=38, background="white", fieldbackground="white", borderwidth=0, font=("Microsoft YaHei UI", 9))
        style.map("Treeview", background=[("selected", "#E5F3ED")], foreground=[("selected", "#155F4B")])
        style.configure("Treeview.Heading", padding=(12, 12), background="#F7F8FA", foreground="#6F7A88", relief="flat", font=("Microsoft YaHei UI", 9))

    def _button(self, parent, text, command, primary=False, tracked=True):
        button = ctk.CTkButton(parent, text=text, command=command, height=40, width=130,
            corner_radius=9, fg_color=COLORS["accent"] if primary else "#F0F2F5",
            hover_color=COLORS["accent_hover"] if primary else "#E7EBEF",
            text_color="white" if primary else "#424D5A",
            text_color_disabled="#9BA5AE", font=("Microsoft YaHei UI", 12, "bold" if primary else "normal"))
        if tracked:
            self.form_controls.append(button)
        return button

    def _enable_keyboard_buttons(self, parent):
        for child in parent.winfo_children():
            if isinstance(parent, ctk.CTkButton) and isinstance(child, tk.Label):
                child.configure(takefocus=True)
                child.bind("<FocusIn>", lambda event, button=parent: button.configure(border_width=2, border_color=COLORS["accent"]), add=True)
                child.bind("<FocusOut>", lambda event, button=parent: button.configure(border_width=0), add=True)
                child.bind("<Return>", lambda event, button=parent: button.invoke(), add=True)
                child.bind("<KeyRelease-space>", lambda event, button=parent: button.invoke(), add=True)
            self._enable_keyboard_buttons(child)

    def _entry(self, parent, field, row, label, secret=False):
        field_label = ctk.CTkLabel(parent, text=label, text_color="#66717E", font=("Microsoft YaHei UI", 12), height=20)
        field_label.grid(row=row, column=0, columnspan=2, sticky="w", pady=(12, 5))
        entry = ctk.CTkEntry(parent, textvariable=self.fields[field], show="•" if secret else "", height=40,
            corner_radius=8, border_width=1, border_color=COLORS["border"], fg_color="#FBFCFD",
            text_color=COLORS["text"], font=("Microsoft YaHei UI", 12))
        entry.grid(row=row + 1, column=0, columnspan=2, sticky="ew")
        self._focus_entry(entry)
        field_label.bind("<Button-1>", lambda event: entry.focus_set(), add=True)
        self.form_controls.append(entry)
        return entry

    def _focus_entry(self, entry):
        entry.bind("<FocusIn>", lambda event: entry.configure(border_color=COLORS["accent"], border_width=2), add=True)
        entry.bind("<FocusOut>", lambda event: entry.configure(border_color=COLORS["border"], border_width=1), add=True)
        entry.bind("<FocusIn>", lambda event: self._reveal_field(entry), add=True)

    def _reveal_field(self, entry):
        self.update_idletasks()
        top = entry.winfo_rooty() - self.form_content.winfo_rooty()
        offset = self.form_canvas.canvasy(0)
        bottom = top + entry.winfo_height()
        view_height = self.form_canvas.winfo_height()
        content_height = max(self.form_content.winfo_height(), 1)
        if top < offset:
            self.form_canvas.yview_moveto(max(0, top - 10) / content_height)
        elif bottom > offset + view_height:
            self.form_canvas.yview_moveto((bottom - view_height + 10) / content_height)

    def _build(self):
        sidebar = ctk.CTkFrame(self, width=190, fg_color="#FFFFFF", corner_radius=0, border_width=0)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=20, pady=(29, 42))
        with Image.open(APP_ICON) as icon:
            self.brand_image = ctk.CTkImage(light_image=icon.convert("RGBA"), size=(38, 38))
        ctk.CTkLabel(brand, text="", image=self.brand_image, width=38, height=38).pack(side="left")
        ctk.CTkLabel(brand, text="账号工具", font=("Microsoft YaHei UI", 17, "bold"), text_color=COLORS["text"]).pack(side="left", padx=(10, 0))
        self.navigation = []
        for index, title in enumerate(("账号操作", "结果与记录", "批量任务", "目的邮箱池")):
            button = ctk.CTkButton(sidebar, text=title, command=lambda selected=index: self.tabs.select(selected), font=("Microsoft YaHei UI", 13), anchor="w", height=45, corner_radius=9, fg_color="transparent", text_color="#6D7784", hover_color="#F2F5F4")
            button.pack(fill="x", padx=14, pady=4)
            self.navigation.append(button)
        side_bottom = ctk.CTkFrame(sidebar, fg_color="transparent")
        side_bottom.pack(side="bottom", fill="x", padx=14, pady=24)
        ctk.CTkLabel(side_bottom, text="当前连接", text_color="#9AA3AE", font=("Microsoft YaHei UI", 11), anchor="w").pack(fill="x", padx=6, pady=(0, 5))
        ctk.CTkLabel(side_bottom, textvariable=self.connection_note, text_color="#5E6B77", wraplength=154, justify="left", anchor="w", font=("Microsoft YaHei UI", 11)).pack(fill="x", padx=6, pady=(0, 17))
        self.connection_button = self._button(side_bottom, "连接与代理", self.show_connection_settings)
        self.connection_button.pack(fill="x", pady=(0, 8))
        self._button(side_bottom, "打开工作目录", lambda: os.startfile(ROOT), tracked=False).pack(fill="x")

        main = ctk.CTkFrame(self, corner_radius=0, fg_color=COLORS["background"])
        main.pack(side="left", fill="both", expand=True)
        header = ctk.CTkFrame(main, fg_color="transparent")
        header.pack(fill="x", padx=28, pady=(27, 23))
        self.page_title = ctk.CTkLabel(header, text="邮箱与 2FA 管理", text_color=COLORS["text"], font=("Microsoft YaHei UI", 25, "bold"))
        self.page_title.pack(side="left")
        self.clear_draft_button = self._button(header, "清空草稿", self.clear_draft)

        self.tabs = ttk.Notebook(main, style="App.TNotebook")
        self.tabs.pack(fill="both", expand=True, padx=26, pady=(0, 25))
        work = ctk.CTkFrame(self.tabs, fg_color=COLORS["background"], corner_radius=0)
        history = ctk.CTkFrame(self.tabs, fg_color=COLORS["background"], corner_radius=0)
        batch = ctk.CTkFrame(self.tabs, fg_color=COLORS["background"], corner_radius=0)
        self.tabs.add(work, text="执行操作")
        self.tabs.add(history, text="结果与记录")
        self.tabs.add(batch, text="批量任务")
        self._build_work(work)
        self._build_history(history)
        self._build_batch(batch)
        pool = ttk.Frame(self.tabs)
        self.tabs.add(pool, text="目的邮箱池")
        self._build_pool(pool)
        self.tabs.bind("<<NotebookTabChanged>>", self._sync_navigation)
        self._sync_navigation()

    def _sync_navigation(self, event=None):
        if self._closing:
            return
        selected = self.tabs.index(self.tabs.select())
        for index, button in enumerate(self.navigation):
            button.configure(fg_color="#E8F4ED" if index == selected else "transparent", text_color="#187456" if index == selected else "#6D7784")
        self.page_title.configure(text=("邮箱与 2FA 管理", "结果与操作记录", "批量换绑", "目的邮箱池")[selected])
        if selected in (0, 2):
            self.clear_draft_button.pack(side="right")
        else:
            self.clear_draft_button.pack_forget()

    def _restore_draft(self):
        try:
            draft = load_draft(self.draft_path)
        except (OSError, DraftError) as error:
            self._append_log(f"输入草稿恢复失败（{type(error).__name__}）。", "error")
            return
        if not draft:
            return
        self.apply_fields({name: value for name, value in draft["fields"].items() if name in self.fields and isinstance(value, str)})
        if draft.get("mode") in ("account", "token"):
            self.mode.set(draft["mode"])
        if isinstance(draft.get("timeout"), str):
            self.timeout.set(draft["timeout"])
        for kind in ("accounts", "targets"):
            if isinstance(draft.get(kind), str):
                self._set_batch_list(kind, draft[kind])
        if isinstance(draft.get("batch_id"), str) and draft["batch_id"]:
            try:
                self._restore_batch(draft["batch_id"])
            except (OSError, OperationError, ValueError):
                self.batch_note.set("已恢复列表。请重新校验后查看配对。")

    def _schedule_draft_save(self, *_):
        if self.draft_suspended or self._closing:
            return
        if self.draft_save_id is not None:
            self.after_cancel(self.draft_save_id)
        self.draft_save_id = self.after(450, self._save_draft)

    def _save_draft(self):
        self.draft_save_id = None
        if not self.draft_path.parent.is_dir():
            return
        accounts, targets = self._batch_texts()
        fields = {name: field.get() for name, field in self.fields.items()}
        mode, timeout = self.mode.get(), self.timeout.get()
        batch_id = self.current_batch["id"] if self.current_batch and self.batch_snapshot == (accounts, targets) else ""
        try:
            if any(fields.values()) or accounts or targets or mode != "account" or timeout != "180":
                save_draft(self.draft_path, {
                    "fields": fields, "mode": mode, "timeout": timeout,
                    "accounts": accounts, "targets": targets, "batch_id": batch_id,
                })
            else:
                delete_draft(self.draft_path)
        except (OSError, DraftError) as error:
            self._append_log(f"输入草稿保存失败（{type(error).__name__}）。", "error")

    def clear_draft(self):
        if self.busy or not messagebox.askyesno("清空草稿", "清空单账号表单和批量输入草稿？", parent=self):
            return
        try:
            delete_draft(self.draft_path)
        except (OSError, DraftError):
            messagebox.showerror("清空失败", "无法删除输入草稿。", parent=self)
            return
        if self.draft_save_id is not None:
            self.after_cancel(self.draft_save_id)
            self.draft_save_id = None
        self.draft_suspended = True
        try:
            self.apply_fields(dict.fromkeys(self.fields, ""))
            self.mode.set("account")
            self.timeout.set("180")
            self.reveal.set(False)
            self._toggle_reveal()
            self.token_info = None
            self._mode_changed()
            self.batch_tasks = []
            self.batch_states = []
            self.batch_snapshot = None
            self.current_batch = None
            self.batch_name.set("")
            self._set_batch_list("accounts", "")
            self._set_batch_list("targets", "")
            self._render_batch_preview()
            self.batch_note.set("输入草稿已清空")
        finally:
            self.draft_suspended = False

    def _update_connection_note(self):
        settings = self.connection_settings
        browser = "随机 Chrome 模板" if settings["browser"] == "random" else settings["browser"]
        mode = {"default": "默认网络", "fixed": "账号式代理", "api": "API 提取代理"}[settings["proxy_mode"]]
        if settings["proxy_mode"] != "default" and settings["chain_local"]:
            mode = "本机代理 → " + mode
        self.connection_note.set(browser + "\n" + mode)

    def show_connection_settings(self):
        ConnectionDialog(self)

    def _build_work(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=0, minsize=round(330 * self._get_window_scaling()))
        parent.rowconfigure(0, weight=1)

        form_area = ctk.CTkFrame(parent, fg_color="transparent")
        form_area.grid(row=0, column=0, sticky="nsew", padx=(0, 17))
        form_area.columnconfigure(0, weight=1)
        form_area.rowconfigure(0, weight=1)
        self.form_canvas = tk.Canvas(form_area, background=COLORS["background"], highlightthickness=0)
        self.form_canvas.grid(row=0, column=0, sticky="nsew")
        form_scroll = ttk.Scrollbar(form_area, orient="vertical", command=self.form_canvas.yview)
        form_scroll.grid(row=0, column=1, sticky="ns")
        self.form_canvas.configure(yscrollcommand=form_scroll.set)
        self.form_content = ctk.CTkFrame(self.form_canvas, fg_color=COLORS["background"], corner_radius=0)
        content_window = self.form_canvas.create_window((0, 0), window=self.form_content, anchor="nw")
        self.form_canvas.bind("<Configure>", lambda event: self.form_canvas.itemconfigure(content_window, width=event.width))
        self.form_content.bind("<Configure>", lambda event: self.form_canvas.configure(scrollregion=self.form_canvas.bbox("all")))

        paste_card = ctk.CTkFrame(self.form_content, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
        paste_card.pack(fill="x", pady=(0, 12))
        paste_inner = ctk.CTkFrame(paste_card, fg_color="transparent")
        paste_inner.pack(fill="x", padx=19, pady=17)
        ctk.CTkLabel(paste_inner, text="快速填入", text_color=COLORS["text"], font=("Microsoft YaHei UI", 15, "bold")).grid(row=0, column=0, sticky="w")
        self.paste_entry = ctk.CTkEntry(paste_inner, textvariable=self.fields["paste"], show="•", height=40, corner_radius=8, border_width=1, border_color=COLORS["border"], fg_color="#FBFCFD", text_color=COLORS["text"], font=("Microsoft YaHei UI", 12))
        self.paste_entry.grid(row=1, column=0, sticky="ew", pady=(8, 8), padx=(0, 9))
        self._focus_entry(self.paste_entry)
        self.form_controls.append(self.paste_entry)
        clipboard_button = self._button(paste_inner, "从剪贴板填入", self.fill_clipboard)
        clipboard_button.configure(width=105, height=28, fg_color="transparent", text_color=COLORS["accent"])
        clipboard_button.grid(row=0, column=1, sticky="e")
        paste_button = self._button(paste_inner, "填入", self.fill_paste)
        paste_button.configure(width=76)
        paste_button.grid(row=1, column=1, sticky="e")
        ctk.CTkLabel(paste_inner, text="原邮箱----密码----2FA密钥\n目的邮箱----接码API", justify="left", text_color="#89939F", font=("Microsoft YaHei UI", 10)).grid(row=2, column=0, columnspan=2, sticky="w", pady=(3, 0))
        paste_inner.columnconfigure(0, weight=1)

        forms = ctk.CTkFrame(self.form_content, fg_color="transparent")
        forms.pack(fill="x")
        source_card = ctk.CTkFrame(forms, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
        source_card.grid(row=0, column=0, sticky="nsew", pady=(0, 12))
        target_card = ctk.CTkFrame(forms, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
        target_card.grid(row=1, column=0, sticky="nsew")
        forms.columnconfigure(0, weight=1)
        forms.bind("<Configure>", lambda event: self._layout_account_cards(event.width, forms, source_card, target_card), add=True)
        source = ctk.CTkFrame(source_card, fg_color="transparent")
        source.pack(fill="x", padx=19, pady=18)
        target = ctk.CTkFrame(target_card, fg_color="transparent")
        target.pack(fill="x", padx=19, pady=18)
        source.columnconfigure(0, weight=1)
        target.columnconfigure(0, weight=1)

        ctk.CTkLabel(source, text="原账号", text_color=COLORS["text"], font=("Microsoft YaHei UI", 15, "bold")).grid(row=0, column=0, sticky="w")
        imported = self._button(source, "导入文件", self.import_account)
        imported.configure(width=84, height=30, fg_color="transparent", text_color=COLORS["accent"])
        imported.grid(row=0, column=1, sticky="e")
        self.mode_segment = ctk.CTkSegmentedButton(source, values=("账号登录", "已有 AT"), command=self._choose_mode,
            height=36, corner_radius=8, fg_color="#F0F2F5", selected_color="white", selected_hover_color="#F9FAFB",
            unselected_color="#F0F2F5", unselected_hover_color="#E8ECEF", text_color="#354650", text_color_disabled="#A1A9B2", font=("Microsoft YaHei UI", 12))
        self.mode_segment.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(13, 0))
        self.form_controls.append(self.mode_segment)
        self._entry(source, "email", 2, "原邮箱")
        self.password_entry = self._entry(source, "password", 4, "原密码", secret=True)
        self.secret_entry = self._entry(source, "totp_secret", 6, "原 2FA 密钥", secret=True)
        self.token_frame = ctk.CTkFrame(source, fg_color="transparent")
        self.token_frame.grid(row=8, column=0, columnspan=2, sticky="ew", pady=(12, 0))
        self.token_frame.columnconfigure(0, weight=1)
        ctk.CTkLabel(self.token_frame, text="AT 或登录 JSON", text_color="#66717E", font=("Microsoft YaHei UI", 12)).grid(row=0, column=0, sticky="w", pady=(0, 5))
        self.token_entry = ctk.CTkEntry(self.token_frame, textvariable=self.fields["token"], show="•", height=40, corner_radius=8, border_width=1, border_color=COLORS["border"], fg_color="#FBFCFD", text_color=COLORS["text"])
        self.token_entry.grid(row=1, column=0, sticky="ew")
        self._focus_entry(self.token_entry)
        self.form_controls.append(self.token_entry)
        token_import = self._button(self.token_frame, "载入", self.import_token)
        token_import.configure(width=62)
        token_import.grid(row=1, column=1, padx=(8, 0))

        source_actions = ctk.CTkFrame(source, fg_color="transparent")
        source_actions.grid(row=9, column=0, columnspan=2, sticky="ew", pady=(15, 0))
        reveal = ctk.CTkCheckBox(source_actions, text="显示敏感内容", variable=self.reveal, command=self._toggle_reveal, checkbox_width=18, checkbox_height=18, corner_radius=4, border_width=1, fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], text_color="#75818D", font=("Microsoft YaHei UI", 11))
        reveal.pack(side="left")
        self.form_controls.append(reveal)

        ctk.CTkLabel(target, text="目的邮箱", text_color=COLORS["text"], font=("Microsoft YaHei UI", 15, "bold")).grid(row=0, column=0, sticky="w")
        import_target = self._button(target, "导入配置", self.import_target)
        import_target.configure(width=84, height=30, fg_color="transparent", text_color=COLORS["accent"])
        import_target.grid(row=0, column=1, sticky="e")
        self._entry(target, "target_email", 1, "新邮箱地址")
        self._entry(target, "code_api", 3, "接码 API 地址")
        ctk.CTkLabel(target, text="接码等待（秒）", text_color="#66717E", font=("Microsoft YaHei UI", 12)).grid(row=5, column=0, sticky="w", pady=(12, 5))
        timeout = ctk.CTkEntry(target, textvariable=self.timeout, width=100, height=38, corner_radius=8, border_width=1, border_color=COLORS["border"], fg_color="#FBFCFD", text_color=COLORS["text"])
        timeout.grid(row=5, column=1, sticky="e", pady=(12, 5))
        self._focus_entry(timeout)
        self.form_controls.append(timeout)
        self._bind_form_scroll(self.form_content)

        actions = ctk.CTkFrame(parent, fg_color="transparent")
        actions.grid(row=1, column=0, sticky="ew", padx=(0, 17), pady=(14, 0))
        actions.columnconfigure(0, weight=1)
        self.start_button = self._button(actions, "开始换绑", lambda: self.start("change"), primary=True)
        self.start_button.configure(height=44)
        self.start_button.grid(row=0, column=0, sticky="ew", padx=(0, 9))
        self.login_button = self._button(actions, "仅登录获取 AT", lambda: self.start("login"))
        self.login_button.configure(height=44)
        self.login_button.grid(row=0, column=1, sticky="e")

        log_card = ctk.CTkFrame(parent, fg_color="#16232C", corner_radius=14)
        log_card.grid(row=0, column=1, rowspan=2, sticky="nsew")
        log_header = ctk.CTkFrame(log_card, fg_color="transparent")
        log_header.pack(fill="x", padx=20, pady=(19, 10))
        ctk.CTkLabel(log_header, text="运行日志", text_color="#ECF2F4", font=("Microsoft YaHei UI", 15, "bold")).pack(side="left")
        copy_log = ctk.CTkButton(log_header, text="复制", command=self.copy_logs, width=48, height=28, corner_radius=6, fg_color="#293B46", hover_color="#36505C", text_color="#BDD0D8", font=("Microsoft YaHei UI", 11))
        copy_log.pack(side="right")
        self.status_label = ctk.CTkLabel(log_card, textvariable=self.status, text_color="#8EACA6", font=("Microsoft YaHei UI", 11), wraplength=260, anchor="w", justify="left")
        self.status_label.pack(fill="x", padx=20, pady=(0, 10))
        self.progress_bar = ttk.Progressbar(log_card, mode="indeterminate")
        self.progress_bar.pack(fill="x", padx=20, pady=(0, 14))
        log_body = ctk.CTkFrame(log_card, fg_color="transparent")
        log_body.pack(fill="both", expand=True, padx=7, pady=(0, 8))
        log_body.columnconfigure(0, weight=1)
        log_body.rowconfigure(0, weight=1)
        self.log_text = tk.Text(log_body, width=1, height=7, wrap="word", relief="flat", background="#16232C", foreground="#B3C8D0", insertbackground="white", selectbackground="#325650", font=("Microsoft YaHei UI", 10), padx=13, pady=8, borderwidth=0, highlightthickness=0, state="disabled")
        self.log_text.tag_configure("timestamp", foreground="#6D8A96")
        self.log_text.tag_configure("error", foreground="#FFB7A9")
        self.log_text.tag_configure("success", foreground="#8FE0C2")
        self.log_text.grid(row=0, column=0, sticky="nsew")
        log_scroll = ctk.CTkScrollbar(log_body, orientation="vertical", command=self.log_text.yview, fg_color="transparent", button_color="#334A55", button_hover_color="#46636E", width=10)
        log_scroll.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=log_scroll.set)

    def _layout_account_cards(self, width, container, source, target):
        wide = width >= 640 * self._get_window_scaling()
        row, column = (0, 1) if wide else (1, 0)
        position = target.grid_info()
        if position.get("row") == row and position.get("column") == column:
            return
        container.columnconfigure(0, weight=1, uniform="account_cards" if wide else "")
        container.columnconfigure(1, weight=1 if wide else 0, uniform="account_cards" if wide else "")
        source.grid_configure(padx=(0, 6) if wide else (0, 0), pady=(0, 0) if wide else (0, 12))
        target.grid_configure(row=row, column=column, padx=(6, 0) if wide else (0, 0))

    def _build_batch(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
        parent.rowconfigure(2, weight=1)
        editors = ctk.CTkFrame(parent, fg_color="transparent")
        editors.grid(row=0, column=0, sticky="nsew")
        editors.columnconfigure((0, 1), weight=1, uniform="batch_inputs")
        editors.rowconfigure(0, weight=1)
        self.batch_counts = {}
        for column, kind, title, hint in (
            (0, "accounts", "原账号列表", "每行 邮箱----密码----2FA密钥"),
            (1, "targets", "目的邮箱池导入", "每行 邮箱----接码API，可多于原账号数量"),
        ):
            card = ctk.CTkFrame(editors, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
            card.grid(row=0, column=column, sticky="nsew", padx=(0, 7) if column == 0 else (7, 0))
            card.columnconfigure(0, weight=1)
            card.rowconfigure(2, weight=1)
            header = ctk.CTkFrame(card, fg_color="transparent")
            header.grid(row=0, column=0, sticky="ew", padx=17, pady=(16, 3))
            ctk.CTkLabel(header, text=title, text_color=COLORS["text"], font=("Microsoft YaHei UI", 15, "bold")).pack(side="left")
            count = tk.StringVar(self, value="0 条")
            self.batch_counts[kind] = count
            ctk.CTkLabel(header, textvariable=count, text_color=COLORS["muted"], font=("Microsoft YaHei UI", 11)).pack(side="right")
            ctk.CTkLabel(card, text=hint, text_color="#74808D", font=("Microsoft YaHei UI", 11), anchor="w").grid(row=1, column=0, sticky="ew", padx=17, pady=(0, 7))
            editor = ctk.CTkTextbox(card, height=170, fg_color="#F8FAFB", border_width=1, border_color=COLORS["border"], corner_radius=8, text_color=COLORS["text"], font=("Consolas", 12), wrap="none")
            editor.grid(row=2, column=0, sticky="nsew", padx=17, pady=(0, 12))
            editor.bind("<<Modified>>", lambda event, current=kind: self._batch_input_changed(current), add=True)
            editor.bind("<FocusIn>", lambda event, control=editor: control.configure(border_color=COLORS["accent"], border_width=2), add=True)
            editor.bind("<FocusOut>", lambda event, control=editor: control.configure(border_color=COLORS["border"], border_width=1), add=True)
            setattr(self, "batch_" + kind + "_text", editor)
            self.form_controls.append(editor)
            actions = ctk.CTkFrame(card, fg_color="transparent")
            actions.grid(row=3, column=0, sticky="ew", padx=17, pady=(0, 16))
            self._button(actions, "从剪贴板导入", lambda current=kind: self.paste_batch_list(current)).pack(side="left")
            file_button = self._button(actions, "导入 TXT", lambda current=kind: self.import_batch_file(current))
            file_button.configure(width=90)
            file_button.pack(side="right")

        self.batch_note = tk.StringVar(self, value="按原账号数量随机抽取可用邮箱，已分配任务保留原邮箱")
        review = ctk.CTkFrame(parent, fg_color="transparent")
        review.grid(row=1, column=0, sticky="ew", pady=12)
        self._button(review, "校验并抽取", self.preview_batch).pack(side="left")
        self._button(review, "并发与代理", lambda: BatchSettingsDialog(self)).pack(side="right")
        self.retry_batch_button = self._button(review, "重试选中账号", self.retry_selected, tracked=False)
        self.retry_batch_button.pack(side="right", padx=(0, 8))
        self.retry_batch_button.configure(state="disabled")
        ctk.CTkLabel(review, textvariable=self.batch_note, text_color=COLORS["muted"], wraplength=440, justify="left", font=("Microsoft YaHei UI", 11)).pack(side="left", padx=12)

        preview = ctk.CTkFrame(parent, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
        preview.grid(row=2, column=0, sticky="nsew")
        preview.columnconfigure(0, weight=1)
        preview.rowconfigure(1, weight=1)
        heading = ctk.CTkFrame(preview, fg_color="transparent")
        heading.grid(row=0, column=0, sticky="ew", padx=17, pady=(14, 10))
        ctk.CTkLabel(heading, text="配对与执行结果", text_color=COLORS["text"], font=("Microsoft YaHei UI", 15, "bold")).pack(side="left")
        ctk.CTkLabel(heading, textvariable=self.batch_name, text_color=COLORS["muted"], font=("Microsoft YaHei UI", 11)).pack(side="right")
        table = ctk.CTkFrame(preview, fg_color="transparent")
        table.grid(row=1, column=0, sticky="nsew", padx=17)
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        columns = ("number", "account", "target", "status", "detail")
        self.batch_tree = ttk.Treeview(table, columns=columns, show="headings", height=5)
        for key, label, width in zip(columns, ("序号", "原账号", "目的邮箱", "状态", "当前步骤或原因"), (55, 205, 205, 85, 280)):
            self.batch_tree.heading(key, text=label)
            self.batch_tree.column(key, width=width, minwidth=50, stretch=key in ("account", "target", "detail"))
        self.batch_tree.grid(row=0, column=0, sticky="nsew")
        vertical = ctk.CTkScrollbar(table, command=self.batch_tree.yview, width=10, fg_color="transparent", button_color="#DEE3E9")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ctk.CTkScrollbar(table, orientation="horizontal", command=self.batch_tree.xview, height=10, fg_color="transparent", button_color="#DEE3E9")
        horizontal.grid(row=1, column=0, sticky="ew")
        self.batch_tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.batch_tree.tag_configure("success", foreground="#1A8968")
        for status in ("failed", "partial", "blocked", "uncertain", "timeout", "cooldown"):
            self.batch_tree.tag_configure(status, foreground="#B45D48")
        self.batch_tree.bind("<<TreeviewSelect>>", self.show_batch_detail)
        self.batch_detail = tk.StringVar(self, value="")
        ctk.CTkLabel(preview, textvariable=self.batch_detail, text_color=COLORS["muted"], anchor="w", justify="left", wraplength=850, font=("Microsoft YaHei UI", 11)).grid(row=2, column=0, sticky="ew", padx=17, pady=(5, 12))

        footer = ctk.CTkFrame(parent, fg_color="transparent")
        footer.grid(row=3, column=0, sticky="ew", pady=(13, 0))
        self.batch_start_button = self._button(footer, "开始批量执行", self.start_batch, primary=True)
        self.batch_start_button.pack(side="left")
        self.batch_stop_button = self._button(footer, "完成当前条后停止", self.stop_batch, tracked=False)
        self.batch_stop_button.pack(side="left", padx=9)
        self.batch_stop_button.configure(state="disabled")
        self.batch_summary = tk.StringVar(self, value="")
        ctk.CTkLabel(footer, textvariable=self.batch_summary, text_color=COLORS["muted"], wraplength=420, justify="left", font=("Microsoft YaHei UI", 11)).pack(side="left", padx=5)

    def _batch_input_changed(self, kind):
        if self._closing:
            return
        editor = getattr(self, "batch_" + kind + "_text")
        if not editor.edit_modified():
            return
        editor.edit_modified(False)
        count = sum(bool(line.strip()) for line in editor.get("1.0", "end-1c").splitlines())
        self.batch_counts[kind].set(f"{count} 条")
        if self.batch_snapshot is not None and self._batch_texts() != self.batch_snapshot:
            self.batch_note.set("列表已修改，请重新校验抽取")
        self._schedule_draft_save()

    def _batch_texts(self):
        return (self.batch_accounts_text.get("1.0", "end-1c"), self.batch_targets_text.get("1.0", "end-1c"))

    def paste_batch_list(self, kind):
        if self.busy:
            return
        try:
            text = self.clipboard_get()
        except tk.TclError:
            messagebox.showerror("剪贴板", "剪贴板里没有可读取的文本。", parent=self)
            return
        self._set_batch_list(kind, text)

    def _set_batch_list(self, kind, text):
        editor = getattr(self, "batch_" + kind + "_text")
        editor.delete("1.0", "end")
        editor.insert("1.0", text)
        self._batch_input_changed(kind)

    def import_batch_file(self, kind):
        if self.busy:
            return
        path = filedialog.askopenfilename(parent=self, title="选择原账号列表" if kind == "accounts" else "选择目的邮箱列表", filetypes=[("TXT 列表", "*.txt"), ("所有文件", "*.*")])
        if path:
            try:
                self._set_batch_list(kind, Path(path).read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeError) as error:
                messagebox.showerror("导入失败", str(error), parent=self)

    def preview_batch(self):
        if self.busy:
            return
        texts = self._batch_texts()
        try:
            accounts = parse_account_list(texts[0])
            if texts[1].strip():
                self.target_pool.import_targets(parse_target_list(texts[1]))
            tasks = self.target_pool.plan(accounts)
            batches = self.batch_history.batches()
            account_emails = [task["account"]["email"] for task in tasks]
            existing_batch = next((batch for batch in batches if set(account_emails).issubset({row["account"] for row in batch["rows"]})), None)
        except (OperationError, OSError, ValueError) as error:
            self.batch_note.set(str(error))
            messagebox.showerror("请检查批量列表", str(error), parent=self)
            return
        self.batch_tasks = tasks
        self.batch_snapshot = texts
        self.current_batch = existing_batch
        self.batch_name.set(existing_batch["name"] if existing_batch else "")
        self.batch_states = [
            {"status": "success", "detail": "该账号已完成，已读取邮箱池记录"} if task["completed"]
            else {"status": "pending", "detail": "等待执行"} for task in tasks
        ]
        self._render_batch_preview()
        self.batch_note.set(f"已分配 {len(tasks)} 组，目的邮箱随机抽取")
        self._save_current_batch()
        self._schedule_draft_save()
        self.refresh_pool()
        self.refresh_history()

    def _restore_batch(self, batch_id):
        batch = next((batch for batch in self.batch_history.batches() if batch["id"] == batch_id), None)
        if batch is None:
            return
        texts = self._batch_texts()
        accounts = parse_account_list(texts[0])
        rows = {row["account"]: row for row in batch["rows"]}
        targets = self.target_pool.entries()
        tasks, states = [], []
        for account in accounts:
            row = rows.get(account["email"])
            if row is None:
                raise ValueError("batch account is missing")
            target = targets.get(row["target"], {})
            if row["status"] != "success" and not target.get("code_api"):
                raise ValueError("batch target is missing")
            tasks.append({
                "account": {name: account[name] for name in ("email", "password", "totp_secret")},
                "target": {"email": row["target"], "code_api": target.get("code_api", "")},
            })
            state = {name: row.get(name) for name in ("status", "detail", "result")}
            if state["status"] == "running":
                state.update(status="uncertain", detail="上次执行未结束，请先核对实际结果")
            states.append(state)
        self.batch_tasks = tasks
        self.batch_states = states
        self.batch_snapshot = texts
        self.current_batch = batch
        self.batch_name.set(batch["name"])
        self._render_batch_preview()
        self.batch_note.set(f"已恢复上次批次的 {len(tasks)} 组配对")

    def _render_batch_preview(self):
        self.batch_tree.delete(*self.batch_tree.get_children())
        for index, task in enumerate(self.batch_tasks):
            self.batch_tree.insert("", "end", iid=str(index), values=(index + 1, task["account"]["email"], task["target"]["email"], "待执行", "等待执行"))
            self._update_batch_row(index, self.batch_states[index]["status"], self.batch_states[index]["detail"])
        self._update_batch_summary()
        self.show_batch_detail()
        try:
            self._refresh_batch_holds()
        except (OSError, UnicodeError):
            self._append_log("读取 On hold 冷却记录失败。", "error")

    def _refresh_batch_holds(self):
        if not self.batch_tasks:
            return
        holds = email_hold_deadlines(ROOT / "operations.jsonl")
        now = datetime.now(timezone.utc)
        for index, (task, state) in enumerate(zip(self.batch_tasks, self.batch_states, strict=True)):
            deadline = holds.get(task["account"]["email"].casefold())
            hold_failure = (
                state["status"] in ("blocked", "failed") and is_hold_reason(state["detail"])
            )
            if deadline is None:
                continue
            if deadline > now and (state["status"] in ("pending", "cooldown") or hold_failure):
                detail = hold_message(deadline)
                if state["status"] != "cooldown" or state["detail"] != detail:
                    self._update_batch_row(index, "cooldown", detail, reveal=False)
            elif deadline <= now and (state["status"] == "cooldown" or hold_failure):
                self._update_batch_row(index, "pending", "冷却已结束，账号已恢复可用", reveal=False)

    def _poll_email_holds(self):
        if self._closing:
            return
        if not self.busy and any(state["status"] == "cooldown" for state in self.batch_states):
            try:
                self._refresh_batch_holds()
            except (OSError, UnicodeError):
                pass
        self.after(15000, self._poll_email_holds)

    def start_batch(self):
        selected = [
            index for index, state in enumerate(self.batch_states)
            if state["status"] in ("pending", "cooldown") or (
                state["status"] in ("failed", "blocked")
                and error_category({"status": state["status"], "reason": state["detail"]}) == REAUTH_LABEL
            )
        ]
        self._start_batch_jobs(selected)

    def retry_selected(self):
        if self.busy:
            return
        selection = self.batch_tree.selection()
        if len(selection) == 1:
            index = int(selection[0])
            if self.batch_states[index]["status"] not in ("success", "running"):
                self._start_batch_jobs([index], single_retry=True)

    def _require_retryable_failure(self, account, target):
        try:
            entries = read_latest_outcomes(ROOT / "operations.jsonl", include_active=True)
        except FileNotFoundError:
            entries = []
        latest = next((entry for entry in entries if entry["account"].strip().casefold() == account.casefold()), {})
        if latest.get("target_email") == target and can_reauthenticate_email_change(latest):
            return
        if not can_retry_connection(latest, target):
            raise OperationError("单条重试适用于请求发出前的连接故障，或换绑前需要重新登录的账号。请先查看最新记录。", "blocked")

    def _start_batch_jobs(self, indexes, single_retry=False):
        if self.busy:
            return
        if self.batch_snapshot is None or self.batch_snapshot != self._batch_texts():
            messagebox.showerror("请先抽取", "请点击“校验并抽取”，核对原账号和目的邮箱。", parent=self)
            return
        try:
            self._refresh_batch_holds()
            cooling = [index for index in indexes if self.batch_states[index]["status"] == "cooldown"]
            if single_retry and cooling:
                messagebox.showinfo("账号冷却中", self.batch_states[cooling[0]]["detail"], parent=self)
                return
            indexes = [index for index in indexes if index not in cooling]
            if not indexes and cooling:
                self.batch_note.set(f"{len(cooling)} 组账号仍在冷却，查看配对列表中的恢复时间。")
                self._save_current_batch()
                return
            timeout = int(self.timeout.get())
            if timeout <= 0:
                raise ValueError()
            connections = self.batch_connections(1 if single_retry else None)
            for connection in connections:
                validate_settings(connection)
            if single_retry:
                task = self.batch_tasks[indexes[0]]
                self._require_retryable_failure(task["account"]["email"], task["target"]["email"])
        except ValueError as error:
            messagebox.showerror("请检查配置", str(error) or "接码等待时长应为正整数。", parent=self)
            return
        except (OSError, OperationError) as error:
            messagebox.showinfo("暂不能重试", str(error), parent=self)
            return
        jobs = []
        for index in indexes:
            task = self.batch_tasks[index]
            key = hashlib.sha256((task["account"]["email"] + "\n" + task["target"]["email"]).encode()).hexdigest()[:24]
            payload = {
                "mode": "account", "account": dict(task["account"]), "target": dict(task["target"]),
                "token": None, "timeout": timeout, "connection": dict(self.connection_settings),
                "token_path": ROOT / "state" / (key + ".at.json"), "resume": True, "pool": True,
            }
            if single_retry:
                payload["single_retry"] = True
            jobs.append((index, payload))
        try:
            if self.current_batch is None:
                self.current_batch = self.batch_history.create(self.batch_tasks, self.batch_states)
            else:
                self.current_batch = self.batch_history.save(self.current_batch, self.batch_tasks, self.batch_states)
        except (OSError, ValueError) as error:
            messagebox.showerror("批次记录保存失败", str(error), parent=self)
            return
        self.batch_name.set(self.current_batch["name"])
        self._schedule_draft_save()
        for connection in connections:
            connection["batch_id"] = self.current_batch["id"]
        self._update_batch_summary()
        self.refresh_history()
        if not jobs:
            self.batch_note.set("本轮列表已执行完毕")
            return
        self._set_busy(True)
        self.batch_stop.clear()
        self.batch_stop_button.configure(state="normal")
        note = f"准备执行 {len(jobs)} 组"
        if cooling:
            note += f"，跳过 {len(cooling)} 组冷却中的账号"
        self.batch_note.set(note)
        self.worker = threading.Thread(target=self._run_batch, args=(jobs, connections), daemon=True)
        self.worker.start()

    def stop_batch(self):
        self.batch_stop.set()
        self.batch_stop_button.configure(state="disabled")
        self.batch_summary.set("完成当前条后停止")

    def batch_connections(self, workers=None):
        workers = int(self.batch_settings["workers"]) if workers is None else workers
        if workers < 1:
            raise ValueError("并发数量应为正整数。")
        proxies = [normalize_proxy(line, self.connection_settings["proxy_scheme"])
                   for line in self.batch_settings["proxies"].splitlines() if line.strip()]
        if len(set(proxies)) != len(proxies):
            raise ValueError("并发代理列表包含重复地址。")
        if workers > 1 and len(proxies) < workers:
            raise ValueError(f"并发 {workers} 路需要至少 {workers} 个不同的代理地址。")
        if not proxies:
            return [dict(self.connection_settings)]
        return [{**self.connection_settings, "proxy_mode": "fixed", "proxy": proxy, "proxy_row": index}
                for index, proxy in enumerate(proxies[:workers], 1)]

    def _run_batch(self, jobs, connections):
        completed = 0
        failure_reason = None
        pending = queue.Queue()
        for item in jobs:
            pending.put(item)
        counter_lock = threading.Lock()

        def run_slot(connection):
            nonlocal completed
            while not self.batch_stop.is_set():
                try:
                    index, original_payload = pending.get_nowait()
                except queue.Empty:
                    return
                if self.batch_stop.is_set():
                    return
                payload = {**original_payload, "connection": connection}
                def progress(text, row=index):
                    self.events.put(("batch_progress", {"index": row, "text": text}))
                progress("正在执行")
                try:
                    outcome = self._perform_task("change", payload, progress)
                except Exception as error:
                    outcome = {"ok": False, "status": "uncertain", "reason": f"任务线程异常（{type(error).__name__}），请通过恢复记录确认实际进度。"}
                    self.batch_stop.set()
                self.events.put(("batch_result", {"index": index, "outcome": outcome}))
                if outcome.get("status") == "busy":
                    self.batch_stop.set()
                    return
                with counter_lock:
                    completed += 1
        try:
            with exclusive_run(), ThreadPoolExecutor(max_workers=min(len(connections), len(jobs))) as executor:
                futures = [executor.submit(run_slot, connection) for connection in connections[:len(jobs)]]
                for future in futures:
                    future.result()
        except OperationError as error:
            self.batch_stop.set()
            failure_reason = str(error)
            self.events.put(("batch_error", failure_reason))
        except Exception as error:
            self.batch_stop.set()
            failure_reason = f"批量工作线程异常（{type(error).__name__}），请检查任务恢复记录。"
            self.events.put(("batch_error", failure_reason))
        finally:
            self.events.put(("batch_done", {"completed": completed, "stopped": completed < len(jobs), "reason": failure_reason}))

    def _build_pool(self, parent):
        header = ctk.CTkFrame(parent, fg_color="transparent")
        header.pack(fill="x", pady=(0, 12))
        self.pool_note = tk.StringVar(self)
        ctk.CTkLabel(header, textvariable=self.pool_note, font=("Microsoft YaHei UI", 12), text_color=COLORS["muted"]).pack(side="left")
        self._button(header, "刷新邮箱池", self.refresh_pool, tracked=False).pack(side="right")
        table = ctk.CTkFrame(parent, fg_color="white", corner_radius=12)
        table.pack(fill="both", expand=True)
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.pool_tree = ttk.Treeview(table, columns=("email", "status", "account", "reason"), show="headings")
        for key, label, width in (("email", "目的邮箱", 240), ("status", "状态", 95), ("account", "分配给原账号", 240), ("reason", "记录", 340)):
            self.pool_tree.heading(key, text=label)
            self.pool_tree.column(key, width=width, minwidth=85)
        self.pool_tree.grid(row=0, column=0, sticky="nsew", padx=(12, 0), pady=(12, 0))
        vertical = ctk.CTkScrollbar(table, command=self.pool_tree.yview)
        vertical.grid(row=0, column=1, sticky="ns", pady=12)
        horizontal = ctk.CTkScrollbar(table, orientation="horizontal", command=self.pool_tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 12))
        self.pool_tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.pool_tree.tag_configure("available", foreground=COLORS["accent"])
        self.pool_tree.tag_configure("linked", foreground=COLORS["error"])
        self.refresh_pool()

    def refresh_pool(self):
        try:
            entries = self.target_pool.entries()
        except (OSError, ValueError, OperationError) as error:
            self.pool_note.set("邮箱池读取失败，请检查记录文件。")
            self._append_log(str(error), "error")
            return
        rows = self.pool_tree.get_children()
        if rows:
            self.pool_tree.delete(*rows)
        counts = {status: 0 for status in POOL_LABELS}
        for email, item in entries.items():
            counts[item["status"]] += 1
            self.pool_tree.insert("", "end", values=(email, POOL_LABELS[item["status"]], item.get("account", ""), item.get("reason", "")), tags=(item["status"],))
        self.pool_note.set(" · ".join(f"{label} {counts[status]}" for status, label in POOL_LABELS.items()))

    def _update_batch_row(self, index, status, detail, *, reveal=True):
        self.batch_states[index] = {**self.batch_states[index], "status": status, "detail": detail}
        label = {"pending": "待执行", "running": "执行中"}.get(status, STATUS_LABELS.get(status, status))
        if status in ("failed", "blocked") and error_category({"status": status, "reason": detail}) == REAUTH_LABEL:
            label = REAUTH_LABEL
        self.batch_tree.set(str(index), "status", label)
        self.batch_tree.set(str(index), "detail", detail)
        self.batch_tree.item(str(index), tags=(status,))
        if reveal:
            self.batch_tree.see(str(index))
        if self.batch_tree.selection() == (str(index),):
            self.show_batch_detail()
        self._update_batch_summary()

    def _update_batch_summary(self):
        if self.current_batch:
            current_rows = {task["account"]["email"]: state for task, state in zip(self.batch_tasks, self.batch_states)}
            rows = [current_rows.get(row["account"], row) for row in self.current_batch["rows"]]
        else:
            rows = self.batch_states
        self.batch_summary.set(batch_count_text(rows))

    def _save_current_batch(self):
        if self.current_batch is None:
            return
        try:
            self.current_batch = self.batch_history.save(self.current_batch, self.batch_tasks, self.batch_states)
        except (OSError, ValueError) as error:
            self._append_log(f"批次记录保存失败（{type(error).__name__}），请保留操作记录和恢复文件。", "error")

    def show_batch_detail(self, event=None):
        selection = self.batch_tree.selection()
        state = self.batch_states[int(selection[0])] if len(selection) == 1 else None
        self.batch_detail.set(state["detail"] if state else "")
        available = state and self.current_batch is not None and not self.busy and state["status"] not in ("success", "running")
        self.retry_batch_button.configure(state="normal" if available else "disabled")

    def _bind_form_scroll(self, widget):
        tk.Misc.bind(widget, "<MouseWheel>", self._scroll_form, add=True)
        for child in widget.winfo_children():
            self._bind_form_scroll(child)

    def _scroll_form(self, event):
        if self.form_content.winfo_height() > self.form_canvas.winfo_height():
            self.form_canvas.yview_scroll(-int(event.delta / 120), "units")
            return "break"

    def _build_history(self, parent):
        result_card = ctk.CTkFrame(parent, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
        result_card.pack(fill="x", pady=(0, 12))
        result_header = ctk.CTkFrame(result_card, fg_color="transparent")
        result_header.pack(fill="x", padx=20, pady=(18, 10))
        ctk.CTkLabel(result_header, text="批次与成功结果", text_color=COLORS["text"], font=("Microsoft YaHei UI", 15, "bold")).pack(side="left")
        self._button(result_header, "复制全部结果", self.copy_results, tracked=False).pack(side="right")
        result_filter = ctk.CTkFrame(result_card, fg_color="transparent")
        result_filter.pack(fill="x", padx=20, pady=(0, 10))
        self.result_batch_menu = ctk.CTkOptionMenu(result_filter, variable=self.result_scope, values=["全部批次"], command=lambda value: self._render_results(), width=300, height=32, fg_color="#EDF4F1", button_color="#D7EAE1", button_hover_color="#C5DECF", text_color=COLORS["text"], font=("Microsoft YaHei UI", 11))
        self.result_batch_menu.pack(side="left")
        self.copy_batch_button = self._button(result_filter, "复制所选批次", self.copy_batch_results, tracked=False)
        self.copy_batch_button.pack(side="right")
        self.copy_batch_button.configure(state="disabled")
        self.result_text = tk.Text(result_card, height=5, wrap="none", relief="flat", background="#F6F8F9", foreground="#3C5F57", font=("Consolas", 11), padx=12, pady=12, borderwidth=0, highlightthickness=0, state="disabled")
        self.result_text.pack(fill="x", padx=20)
        horizontal = ctk.CTkScrollbar(result_card, orientation="horizontal", command=self.result_text.xview, fg_color="transparent", button_color="#DBE3E4", button_hover_color="#B9CCCA", height=10)
        horizontal.pack(fill="x", padx=20)
        self.result_text.configure(xscrollcommand=horizontal.set)
        ctk.CTkLabel(result_card, textvariable=self.result_note, text_color="#83918F", font=("Microsoft YaHei UI", 11)).pack(anchor="w", padx=20, pady=(5, 15))

        history_card = ctk.CTkFrame(parent, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
        history_card.pack(fill="both", expand=True)
        history_header = ctk.CTkFrame(history_card, fg_color="transparent")
        history_header.pack(fill="x", padx=20, pady=(16, 12))
        ctk.CTkLabel(history_header, text="操作记录", text_color=COLORS["text"], font=("Microsoft YaHei UI", 15, "bold")).pack(side="left")
        self._button(history_header, "刷新", self.refresh_history, tracked=False).pack(side="right")
        self._button(history_header, "报错统计", self.show_error_stats, tracked=False).pack(side="right", padx=(0, 8))
        self._button(history_header, "403 浏览器换绑", self.show_browser_review, tracked=False).pack(side="right", padx=(0, 8))
        table = ctk.CTkFrame(history_card, fg_color="transparent")
        table.pack(fill="both", expand=True, padx=20)
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        columns = ("time", "account", "target", "stage", "status", "reason")
        self.history_tree = ttk.Treeview(table, columns=columns, show="headings", height=8)
        widths = (125, 180, 180, 155, 82, 260)
        labels = ("时间", "原账号", "目的邮箱", "阶段", "结果", "原因")
        for name, label, width in zip(columns, labels, widths):
            self.history_tree.heading(name, text=label)
            self.history_tree.column(name, width=width, minwidth=65, stretch=False)
        self.history_tree.grid(row=0, column=0, sticky="nsew")
        vertical = ctk.CTkScrollbar(table, orientation="vertical", command=self.history_tree.yview, fg_color="transparent", button_color="#DEE3E9", button_hover_color="#B8C1CB", width=10)
        vertical.grid(row=0, column=1, sticky="ns")
        scrollbar = ctk.CTkScrollbar(table, orientation="horizontal", command=self.history_tree.xview, fg_color="transparent", button_color="#DEE3E9", button_hover_color="#B8C1CB", height=10)
        scrollbar.grid(row=1, column=0, sticky="ew")
        self.history_tree.configure(xscrollcommand=scrollbar.set)
        self.history_tree.configure(yscrollcommand=vertical.set)
        for tag, color in (("success", "#1A8968"), ("already_complete", "#1A8968"), ("blocked", "#A67822"), ("partial", "#BC6940"), ("failed", "#BB4F53"), ("uncertain", "#BC6940")):
            self.history_tree.tag_configure(tag, foreground=color)
        self.history_tree.bind("<<TreeviewSelect>>", self.show_record)
        self.record_detail = tk.Text(history_card, height=4, wrap="word", relief="flat", background="#F7F8FA", foreground="#667580", font=("Microsoft YaHei UI", 9), padx=12, pady=10, borderwidth=0, highlightthickness=0, state="disabled")
        self.record_detail.pack(fill="x", padx=20, pady=(12, 20))

    def show_error_stats(self):
        if self.error_stats_dialog is not None and self.error_stats_dialog.winfo_exists():
            self.error_stats_dialog.refresh()
            self.error_stats_dialog.lift()
            return
        self.error_stats_dialog = ErrorStatsDialog(self, ROOT / "operations.jsonl")

    def show_browser_review(self):
        if self.browser_review is not None and self.browser_review.winfo_exists():
            self.browser_review.lift()
            return
        self.browser_review = show_403_window(
            ROOT / "operations.jsonl", parent=self, on_change=self.start_browser_change, status=self.browser_status,
        )

    def start_browser_change(self, entry, parent):
        if self.busy:
            messagebox.showinfo("任务进行中", "请等待正在执行的任务结束。", parent=parent)
            return
        account = entry["account"].strip()
        try:
            deadline = active_email_holds(ROOT / "operations.jsonl").get(account.casefold())
        except (OSError, UnicodeError):
            messagebox.showerror("无法核对冷却状态", "请检查操作记录文件。", parent=parent)
            return
        if deadline is not None:
            messagebox.showinfo("账号冷却中", hold_message(deadline), parent=parent)
            return
        target = simpledialog.askstring(
            "确认目的邮箱", f"原账号 {account}\n输入你能接收验证邮件的目的邮箱。",
            initialvalue=entry.get("target_email") or "", parent=parent,
        )
        if target is None:
            return
        target = target.strip()
        if not ADDRESS.fullmatch(target) or target.casefold() == account.casefold():
            messagebox.showerror("目的邮箱无效", "请输入有效且不同于原邮箱的地址。", parent=parent)
            return
        self.browser_cancel.clear()
        self._set_busy(True)
        self.browser_status.set("正在启动浏览器……")
        self.worker = threading.Thread(target=self._run_browser_change, args=(account, target), daemon=True)
        self.worker.start()

    def _run_browser_change(self, account, target):
        submitted = False
        recorded_forbidden = False

        def before_submit():
            nonlocal submitted
            with exclusive_run(self.target_pool.lock_path, blocking=True):
                destination = self.target_pool.entries().get(target.lower())
                if destination and (destination["status"] in EXCLUDED_DESTINATIONS or (
                    destination["status"] != "available" and destination.get("account", "").casefold() != account.casefold()
                )):
                    raise BrowserChangeError("目的邮箱在邮箱池中已被占用，请核对后另选地址。")
                record(account, target, "browser_email", "uncertain", "即将提交新邮箱，等待官网确认。")
                submitted = True

        def record_browser_failure(error):
            status = "uncertain" if submitted else "blocked"
            record(account, target if submitted else None, "browser_email", status, str(error), http_status=error.http_status)

        def on_forbidden(error):
            nonlocal recorded_forbidden
            self.events.put(("browser_progress", "官网返回 HTTP 403，自动操作已停止。浏览器仍可手动操作，关闭窗口后结束任务。"))
            record_browser_failure(error)
            recorded_forbidden = True

        ok = False
        try:
            with exclusive_run(ROOT / ".browser.lock"), exclusive_account(account):
                deadline = active_email_holds(ROOT / "operations.jsonl").get(account.casefold())
                if deadline is not None:
                    raise BrowserChangeError(hold_message(deadline))
                entries = read_latest_403(ROOT / "operations.jsonl")
                if not any(item["account"].strip().casefold() == account.casefold() and can_change_in_browser(item) for item in entries):
                    raise BrowserChangeError("该账号的最新结果已不符合浏览器换绑条件。")
                try:
                    change_in_edge(
                        ROOT / "state" / "edge-profile", account, target, self.browser_cancel,
                        lambda text: self.events.put(("browser_progress", text)), before_submit,
                        on_forbidden=on_forbidden,
                    )
                except BrowserChangeError as error:
                    if not recorded_forbidden and (error.http_status or submitted):
                        record_browser_failure(error)
                    raise
                detail = "官网已确认新邮箱。"
                record(account, target, "browser_email", "partial", detail, email_changed=True)
                ok = True
        except (BrowserChangeError, OperationError) as error:
            detail = str(error)
        except (OSError, UnicodeError) as error:
            detail = f"浏览器换绑遇到本地文件错误（{type(error).__name__}），请核对官网结果。"
        except Exception as error:
            detail = f"浏览器换绑意外停止（{type(error).__name__}），请核对官网结果。"
        self.events.put(("browser_done", (ok, detail)))

    def _bind_edit_menu(self):
        menu = tk.Menu(self, tearoff=False)
        for text, event in (("剪切", "<<Cut>>"), ("复制", "<<Copy>>"), ("粘贴", "<<Paste>>"), ("全选", "<<SelectAll>>")):
            menu.add_command(label=text, command=lambda current=event: self.focus_get().event_generate(current))

        def show(event):
            event.widget.focus_set()
            menu.tk_popup(event.x_root, event.y_root)

        for widget_class in ("TEntry", "TSpinbox", "Text"):
            self.bind_class(widget_class, "<Button-3>", show, add=True)

    def _mode_changed(self):
        using_token = self.mode.get() == "token"
        self.mode_segment.set("已有 AT" if using_token else "账号登录")
        if using_token:
            self.token_frame.grid()
        else:
            self.token_frame.grid_remove()
        self.login_button.configure(state="disabled" if using_token or self.busy else "normal")

    def _choose_mode(self, value):
        self.mode.set("token" if value == "已有 AT" else "account")
        self._mode_changed()

    def _toggle_reveal(self):
        mask = "" if self.reveal.get() else "•"
        for entry in (self.password_entry, self.secret_entry, self.token_entry, self.paste_entry):
            entry.configure(show=mask)

    def apply_fields(self, values):
        for field, value in values.items():
            self.fields[field].set(value)

    def fill_paste(self):
        try:
            self.apply_fields(parse_pasted_fields(self.fields["paste"].get()))
            self.fields["paste"].set("")
            self.status.set("已填入，可直接修改各字段")
        except OperationError as error:
            messagebox.showerror("粘贴格式", str(error), parent=self)

    def fill_clipboard(self):
        try:
            text = self.clipboard_get()
        except tk.TclError:
            messagebox.showerror("剪贴板", "剪贴板里没有可读取的文本。", parent=self)
            return
        self.fields["paste"].set(text)
        self.fill_paste()

    def import_account(self):
        path = filedialog.askopenfilename(parent=self, title="选择账号文件", filetypes=[("账号文件", "*.txt *.json"), ("所有文件", "*.*")])
        if path:
            try:
                account = read_account(path)
                self.apply_fields({key: account[key] for key in ("email", "password", "totp_secret")})
                self.mode.set("account")
                self._mode_changed()
            except (OperationError, OSError, ValueError) as error:
                messagebox.showerror("导入失败", str(error), parent=self)

    def import_token(self):
        path = filedialog.askopenfilename(parent=self, title="选择 AT 文件", initialdir=ROOT, filetypes=[("AT 文件", "*.json *.txt"), ("所有文件", "*.*")])
        if path:
            try:
                text = Path(path).read_text(encoding="utf-8-sig")
                token = parse_token(text)
                self.fields["token"].set(text.strip())
                if token.get("original_email") or token.get("email"):
                    self.fields["email"].set(token.get("original_email") or token["email"])
            except (OperationError, OSError, ValueError) as error:
                messagebox.showerror("导入失败", str(error), parent=self)

    def import_target(self):
        path = filedialog.askopenfilename(parent=self, title="选择目的邮箱配置", initialdir=ROOT, filetypes=[("JSON 配置", "*.json")])
        if path:
            try:
                target = load_json(path)
                self.fields["target_email"].set(target["email"])
                self.fields["code_api"].set(target["code_api"])
            except (OSError, ValueError, KeyError, TypeError) as error:
                messagebox.showerror("导入失败", str(error), parent=self)

    def snapshot(self, action):
        values = {field: variable.get() for field, variable in self.fields.items()}
        email = values["email"].strip().lower()
        account_mode = self.mode.get() == "account"
        if account_mode and ("@" not in email or not values["password"] or not values["totp_secret"].strip()):
            raise OperationError("请填写原邮箱、密码和原 2FA 密钥。")
        secret = normalize_secret(values["totp_secret"]) if values["totp_secret"].strip() else None
        token = parse_token(values["token"]) if not account_mode else None
        if token and email and token.get("original_email") and str(token["original_email"]).lower() != email:
            raise OperationError("原邮箱与 AT 登录记录不一致。")
        if token and email:
            token["original_email"] = email
        if action == "change":
            if not values["password"]:
                raise OperationError("请填写原密码，用于保存结果和最终登录验证。")
            target_email = values["target_email"].strip().lower()
            if "@" not in target_email or not values["code_api"].strip().startswith(("https://", "http://")):
                raise OperationError("请填写目的邮箱和完整的接码 API 地址。")
            try:
                timeout = int(self.timeout.get())
            except ValueError as error:
                raise OperationError("接码等待时长应为正整数。") from error
            if timeout <= 0:
                raise OperationError("接码等待时长应大于零。")
        else:
            target_email = ""
            timeout = 180
        return {
            "mode": self.mode.get(),
            "account": {"email": email, "password": values["password"], "totp_secret": secret},
            "token": token,
            "target": {"email": target_email, "code_api": values["code_api"].strip()},
            "timeout": timeout,
            "connection": dict(self.connection_settings),
        }

    def start(self, action):
        if self.busy:
            return
        try:
            payload = self.snapshot(action)
        except (OperationError, ValueError, TypeError) as error:
            messagebox.showerror("请检查输入", str(error), parent=self)
            return
        self._set_busy(True)
        self.status_label.configure(text_color="#9AD7BE")
        self.status.set("正在连接……")
        self.progress_bar.start(12)
        self._append_log("开始登录" if action == "login" else "开始处理本次换绑")
        self.worker = threading.Thread(target=self._run_task, args=(action, payload), daemon=True)
        self.worker.start()

    def _run_task(self, action, payload):
        outcome = self._perform_task(action, payload, lambda text: self.events.put(("progress", text)))
        self.events.put(("done", outcome))

    def _set_busy(self, busy):
        self.busy = busy
        for control in self.form_controls:
            control.configure(state="disabled" if busy else "normal")
        self.show_batch_detail()
        if not busy:
            self.progress_bar.stop()
            self._mode_changed()

    def _perform_task(self, action, payload, progress):
        job = None
        account = payload["account"]
        token = payload["token"]
        token_path = payload.get("token_path", ROOT / "at.json")
        current_stage = "connection"
        reserved = False
        previous_pool_status = None
        with ExitStack() as locks:
            try:
                if not payload.get("pool"):
                    locks.enter_context(exclusive_run())
                locks.enter_context(exclusive_account(account["email"]))
                if action == "change":
                    identity = account["email"] or (token or {}).get("original_email") or (token or {}).get("email")
                    if identity:
                        deadline = active_email_holds(ROOT / "operations.jsonl").get(identity.strip().casefold())
                        if deadline is not None:
                            return {"ok": False, "status": "cooldown", "reason": hold_message(deadline)}
                if payload.get("single_retry"):
                    try:
                        self._require_retryable_failure(account["email"], payload["target"]["email"])
                    except (OSError, OperationError, ValueError):
                        return {"ok": False, "status": "blocked", "reason": "该账号在执行前已有新记录，请核对后再操作。"}
                if payload.get("pool"):
                    previous_pool_status = self.target_pool.reserve(account["email"], payload["target"])
                    reserved = True
                progress("正在建立任务连接")
                with task_connection(payload["connection"], progress=progress, account=account["email"], target_email=payload["target"]["email"]) as connection:
                    description = connection["browser"] + " · " + connection["description"]
                    if connection.get("proxy_row"):
                        description = f"代理第 {connection['proxy_row']} 行 · " + description
                    progress("连接配置 " + description)
                    record(account["email"], payload["target"]["email"], "connection", "configured", description,
                           browser_template=connection["browser"], proxy_row=connection.get("proxy_row"))
                    if action == "change" and previous_pool_status in ("available", "attempted"):
                        target = payload["target"]
                        progress("正在预检目的邮箱")
                        mailbox = Mailbox(target["code_api"], target["email"])
                        with mailbox.http.session:
                            if mailbox.unavailable_before_change():
                                current_stage = "mailbox_preflight"
                                raise OperationError("接码 API 返回错误。Account is unavailable | 602", "blocked")
                    if payload.get("resume") and token_path.exists():
                        token = parse_token(token_path.read_text(encoding="utf-8-sig"))
                        if token.get("original_email") != account["email"]:
                            raise OperationError("该条任务的 AT 恢复文件与原账号不一致。", "blocked")
                        progress("已读取该账号的 AT 与恢复进度")
                    elif payload["mode"] == "account":
                        current_stage = "login"
                        progress("正在验证密码和原 2FA")
                        token = acquire_token(account, token_path, save_default_text=False) if payload.get("token_path") else acquire_token(account)
                        progress("登录成功，AT 已保存")
                    if action == "login":
                        outcome = {"ok": True, "action": action, "token": token}
                    else:
                        save_json(token_path, token)
                        job = ChangeJob(
                            token, payload["target"], account["password"], ROOT / "success.txt",
                            timeout=payload["timeout"], old_secret=account["totp_secret"],
                            token_path=token_path, progress=progress,
                        )
                        job.run()
                        outcome = {"ok": True, "action": action, "token": job.token, "result": job.state["result_line"]}
            except Exception as error:
                secrets = (account["password"], account["totp_secret"], (token or {}).get("access_token"))
                reason = mask_message(str(error), secrets)
                status = getattr(error, "status", "failed")
                try:
                    if job:
                        reason = job.failure(error)
                        if status != "cooldown":
                            status = job.state.get("status", status)
                    else:
                        record(account["email"], payload["target"]["email"], current_stage, status, reason,
                               http_status=getattr(error, "http_status", None), curl_code=getattr(error, "curl_code", None),
                               request_sent=getattr(error, "request_sent", None),
                               **({"email_changed": False} if current_stage == "mailbox_preflight" else {}))
                except (OSError, OperationError) as storage_error:
                    reason += f"\n操作记录写入失败（{type(storage_error).__name__}）。"
                stage = job.state.get("stage", current_stage) if job else current_stage
                email_changed = None if previous_pool_status == "uncertain" else False
                if job:
                    email_changed = job.state.get("email_changed", email_changed)
                label = STAGE_LABELS.get(stage, {"login": "登录", "connection": "建立连接",
                                                 "mailbox_preflight": "预检目的邮箱"}.get(stage, stage))
                outcome = {
                    "ok": False, "action": action, "reason": label + " · " + reason, "status": status,
                    "state_path": str(job.state_path) if job and job.state_path else None,
                    "email_changed": email_changed,
                    "target_linked": stage in ("email_begin", "email_verify") and status != "uncertain" and is_linked_email_error(reason),
                    "target_unavailable": is_unavailable_mailbox(stage, status, email_changed, reason),
                    "http_status": getattr(error, "http_status", None),
                }
            if reserved:
                try:
                    pool_status = self.target_pool.finish(account["email"], payload["target"], outcome)
                    if pool_status == "unavailable":
                        outcome["reason"] += "，目的邮箱已自动剔除，可重新校验并抽取"
                except (OSError, ValueError, OperationError) as error:
                    # The durable reservation continues excluding this destination.
                    progress(f"邮箱池结果保存失败（{type(error).__name__}），分配记录已保留。")
                    outcome["pool_error"] = True
        return outcome

    def _drain_events(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "progress":
                    self.status.set(value)
                    self._append_log(value)
                elif kind == "done":
                    self._finished(value)
                elif kind == "browser_progress":
                    self.browser_status.set(value)
                elif kind == "browser_done":
                    ok, detail = value
                    self._set_busy(False)
                    self.browser_status.set(detail)
                    self._append_log(detail, "success" if ok else "error")
                    self.refresh_history()
                    self.refresh_pool()
                    if self.browser_review is not None and self.browser_review.winfo_exists():
                        self.browser_review.event_generate("<<Refresh403Review>>")
                elif kind == "batch_progress":
                    self._update_batch_row(value["index"], "running", value["text"])
                    self._append_log(f"第 {value['index'] + 1} 组\n" + value["text"])
                elif kind == "batch_result":
                    outcome = value["outcome"]
                    status = "success" if outcome["ok"] else outcome["status"]
                    detail = "换绑、2FA 更新及全部登出完成" if outcome["ok"] else outcome["reason"]
                    if outcome.get("target_linked"):
                        detail += "，目的邮箱已标记为已被绑定"
                    if outcome.get("pool_error"):
                        detail += "，邮箱池结果保存失败，已保留原分配记录"
                    if status == "busy":
                        status = "pending"
                    self._update_batch_row(value["index"], status, detail)
                    if outcome["ok"] and outcome.get("result"):
                        self.batch_states[value["index"]]["result"] = outcome["result"]
                    if not outcome["ok"] and is_hold_reason(detail):
                        try:
                            self._refresh_batch_holds()
                        except (OSError, UnicodeError):
                            pass
                    self._save_current_batch()
                    self._append_log(f"第 {value['index'] + 1} 组\n" + detail, "success" if outcome["ok"] else "error")
                    self.refresh_history()
                    self.refresh_pool()
                elif kind == "batch_error":
                    self._append_log(value, "error")
                    self.batch_note.set(value)
                elif kind == "batch_done":
                    self._set_busy(False)
                    self.batch_stop_button.configure(state="disabled")
                    self._update_batch_summary()
                    self._save_current_batch()
                    self.refresh_history()
                    self.batch_note.set(value.get("reason") or ("已停止，可继续执行待执行任务" if value["stopped"] else "本轮批量执行结束"))
        except queue.Empty:
            pass
        self.poll_id = self.after(100, self._drain_events)

    def _finished(self, outcome):
        self._set_busy(False)
        if outcome["ok"]:
            logged_out = bool(outcome["token"].get("sessions_revoked"))
            self.token_info = None if logged_out else outcome["token"]
            self.fields["token"].set("" if logged_out else json.dumps(outcome["token"], ensure_ascii=False))
            text = "AT 已保存至 at.json / at.txt" if outcome["action"] == "login" else "换绑完成，新凭据已验证，全部登录会话已登出，结果已保存至 success.txt"
            self.status_label.configure(text_color="#9AD7BE")
            self.status.set("登录成功" if outcome["action"] == "login" else "全部成功")
            self._append_log(text, "success")
        else:
            label = STATUS_LABELS.get(outcome["status"], "失败")
            self.status_label.configure(text_color="#F1A89D")
            self.status.set(label + "，请查看运行进度与操作记录")
            self._append_log(label + "\n" + outcome["reason"], "error")
            if outcome.get("state_path"):
                self._append_log("恢复记录已保存至 " + outcome["state_path"])
        self.refresh_history()

    def _append_log(self, message, level=""):
        self.log_text.configure(state="normal")
        separator = "\n\n" if self.log_text.compare("end-1c", ">", "1.0") else ""
        self.log_text.insert("end-1c", separator + datetime.now().strftime("%H:%M:%S") + "\n", "timestamp")
        self.log_text.insert("end-1c", message.rstrip("\n"), level)
        self.log_text.see("end-1c")
        self.log_text.configure(state="disabled")

    def refresh_history(self):
        try:
            path = ROOT / "success.txt"
            text = path.read_text(encoding="utf-8-sig") if path.exists() else ""
            try:
                self.result_batches = self.batch_history.batches()
            except OperationError as error:
                self.result_batches = []
                self._append_log(str(error), "error")
            targets = {row["target"] for batch in self.result_batches for row in batch["rows"]}
            self.success_text = normalize_success_text(text, targets)
            names = ["全部批次", *[batch["name"] for batch in self.result_batches], "历史未分批"]
            self.result_batch_menu.configure(values=names)
            if self.result_scope.get() not in names:
                self.result_scope.set("全部批次")
            self._render_results()
            rows = self.history_tree.get_children()
            if rows:
                self.history_tree.delete(*rows)
            self.history_records = {}
            journal = ROOT / "operations.jsonl"
            lines = journal.read_text(encoding="utf-8").splitlines() if journal.exists() else []
            for line in reversed(lines):
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(item, dict):
                    continue
                when = item.get("time", "")
                try:
                    when = datetime.fromisoformat(when).astimezone().strftime("%m-%d %H:%M:%S")
                except (ValueError, TypeError):
                    pass
                stage = item.get("stage", "")
                name = self.history_tree.insert("", "end", tags=(item.get("status", ""),), values=(
                    when, item.get("account") or "", item.get("target_email") or "",
                    STAGE_LABELS.get(stage, {"login": "登录", "complete": "完成", "token_check": "校验 AT", "input": "读取输入", "connection": "连接配置", "network_retry": "连接重试", "network_error": "连接诊断", "http_response": "HTTP 响应", "browser_template": "模板切换", "browser_email": "浏览器换绑"}.get(stage, stage)),
                    STATUS_LABELS.get(item.get("status"), item.get("status", "")), item.get("reason", ""),
                ))
                self.history_records[name] = item
            if self.error_stats_dialog is not None and self.error_stats_dialog.winfo_exists():
                self.error_stats_dialog.refresh()
        except OSError as error:
            self._append_log(f"读取结果与记录失败（{type(error).__name__}）。")

    def show_record(self, event=None):
        selected = self.history_tree.selection()
        if not selected:
            return
        item = self.history_records.get(selected[0], {})
        details = item.get("reason") or "该条记录表示步骤开始。"
        if item.get("http_status") is not None:
            details += f"\nHTTP {item['http_status']}"
        deadline = hold_deadline(item)
        if deadline is not None:
            details += "\n本次冷却截止 " + deadline.astimezone().strftime("%Y-%m-%d %H:%M")
        if item.get("browser_template"):
            details += "\n兼容模板 " + item["browser_template"]
        if item.get("proxy_row"):
            details += f" · 代理第 {item['proxy_row']} 行"
        if item.get("redirect_address"):
            details += "\n跳转地址 " + item["redirect_address"]
        if item.get("error_detail"):
            details += "\n底层错误 " + item["error_detail"]
        if item.get("page_title"):
            details += "\n页面标题 " + item["page_title"]
        if "challenge_detected" in item:
            details += "\n网页验证标记 " + ("已检测到" if item["challenge_detected"] else "未检测到")
        for name, value in item.get("response_headers", {}).items():
            details += "\n" + name + " = " + value
        if "email_changed" in item:
            yes_no = {True: "已完成", False: "未完成", None: "待确认"}
            details += "\n邮箱换绑 " + yes_no.get(item["email_changed"], "待确认")
            details += "    2FA 更新 " + yes_no.get(item.get("mfa_rotated"), "待确认")
        if "sessions_revoked" in item:
            details += "    全部登出 " + {True: "已完成", False: "未完成", None: "待确认"}.get(item["sessions_revoked"], "待确认")
        self.record_detail.configure(state="normal")
        self.record_detail.delete("1.0", "end")
        self.record_detail.insert("1.0", details)
        self.record_detail.configure(state="disabled")

    def _render_results(self):
        scope = self.result_scope.get()
        grouped_lines = {row["result"] for batch in self.result_batches for row in batch["rows"] if row["status"] == "success" and row.get("result")}
        legacy = [line for line in self.success_text.splitlines() if line and line not in grouped_lines]
        sections = []
        selected_lines = []
        selected = [batch for batch in self.result_batches if scope == "全部批次" or scope == batch["name"]]
        for batch in selected:
            lines = [row["result"] for row in batch["rows"] if row["status"] == "success" and row.get("result")]
            sections.append(batch["name"] + "\n" + batch_count_text(batch["rows"]) + ("\n" + "\n".join(lines) if lines else ""))
            selected_lines.extend(lines)
        if legacy and scope in ("全部批次", "历史未分批"):
            sections.append(("历史未分批\n" if self.result_batches else "") + "\n".join(legacy))
            selected_lines.extend(legacy)
        display = "\n\n".join(sections)
        if not self.result_batches and scope == "全部批次":
            display = self.success_text
        self.result_text.configure(state="normal")
        self.result_text.delete("1.0", "end")
        self.result_text.insert("1.0", display)
        self.result_text.configure(state="disabled")
        self.visible_results = list(dict.fromkeys(selected_lines))
        self.copy_batch_button.configure(state="normal" if scope != "全部批次" and self.visible_results else "disabled")
        self.result_note.set(f"当前 {len(self.visible_results)} 条成功结果 · 新邮箱----原密码----新2FA密钥 · success.txt")

    def copy_batch_results(self):
        text = "\n".join(self.visible_results)
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.result_note.set("已复制所选批次成功结果")

    def copy_results(self):
        text = self.success_text
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.result_note.set("已复制全部成功结果")

    def copy_logs(self):
        text = self.log_text.get("1.0", "end-1c")
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)


class ErrorStatsDialog(ctk.CTkToplevel):
    def __init__(self, app, journal):
        super().__init__(app)
        self.journal = journal
        self.title("报错分类统计")
        self.geometry("530x460")
        self.minsize(460, 360)
        self.transient(app)
        self.configure(fg_color=COLORS["background"])
        panel = ctk.CTkFrame(self, fg_color=COLORS["surface"], corner_radius=12)
        panel.pack(fill="both", expand=True, padx=16, pady=16)
        header = ctk.CTkFrame(panel, fg_color="transparent")
        header.pack(fill="x", padx=16, pady=14)
        self.summary = tk.StringVar(self)
        ctk.CTkLabel(header, textvariable=self.summary, font=("Microsoft YaHei UI", 13, "bold"), text_color=COLORS["text"]).pack(side="left")
        refresh = app._button(header, "刷新", self.refresh, tracked=False)
        refresh.configure(width=72)
        refresh.pack(side="right")

        table = ctk.CTkFrame(panel, fg_color="transparent")
        table.pack(fill="both", expand=True, padx=16)
        self.tree = ttk.Treeview(table, columns=("category", "count"), show="headings", selectmode="none")
        self.tree.heading("category", text="报错类别", anchor="w")
        self.tree.heading("count", text="账号数", anchor="center")
        self.tree.column("category", minwidth=190, anchor="w")
        self.tree.column("count", width=95, minwidth=75, stretch=False, anchor="center")
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar = ctk.CTkScrollbar(table, command=self.tree.yview)
        scrollbar.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scrollbar.set)
        ctk.CTkLabel(panel, text="每个账号只计最近一次结果。有明确原因时优先按原因归类。",
                     font=("Microsoft YaHei UI", 10), text_color=COLORS["muted"], anchor="w").pack(fill="x", padx=16, pady=12)
        app._enable_keyboard_buttons(self)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        try:
            counts = read_error_counts(self.journal)
        except (OSError, UnicodeError):
            self.summary.set("无法读取操作记录")
            return
        self.summary.set(f"最近结果有报错的账号共 {sum(counts.values())} 个")
        for category, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
            self.tree.insert("", "end", values=(category, count))


class BatchSettingsDialog(ctk.CTkToplevel):
    def __init__(self, app):
        super().__init__(app)
        if os.name == "nt" and APP_ICON.exists():
            self.iconbitmap(str(APP_ICON))
        self.app = app
        self.title("批量并发与代理")
        self.geometry("720x520")
        self.minsize(600, 440)
        self.transient(app)
        self.configure(fg_color=COLORS["background"])
        body = ctk.CTkFrame(self, fg_color="white", corner_radius=14)
        body.pack(fill="both", expand=True, padx=22, pady=22)
        header = ctk.CTkFrame(body, fg_color="transparent")
        header.pack(fill="x", padx=20, pady=(20, 12))
        ctk.CTkLabel(header, text="并发数量", font=("Microsoft YaHei UI", 13)).pack(side="left")
        self.workers = tk.StringVar(self, value=str(app.batch_settings["workers"]))
        ctk.CTkEntry(header, textvariable=self.workers, width=90, height=36).pack(side="left", padx=12)
        ctk.CTkLabel(body, text="每行一个代理，每个并发槽固定分配一行", anchor="w", font=("Microsoft YaHei UI", 12)).pack(fill="x", padx=20)
        ctk.CTkLabel(body, text="每行一个代理，可填主机:端口、主机:端口:用户名:密码或代理 URL。单并发留空使用连接设置。", anchor="w", justify="left", wraplength=600, text_color=COLORS["muted"], font=("Microsoft YaHei UI", 11)).pack(fill="x", padx=20, pady=(3, 10))
        self.proxies = ctk.CTkTextbox(body, font=("Consolas", 12), wrap="none", fg_color="#F7F9FA", border_width=1, border_color=COLORS["border"])
        self.proxies.pack(fill="both", expand=True, padx=20)
        self.proxies.insert("1.0", app.batch_settings["proxies"])
        footer = ctk.CTkFrame(body, fg_color="transparent")
        footer.pack(fill="x", padx=20, pady=18)
        app._button(footer, "保存", self._save, primary=True, tracked=False).pack(side="right")
        app._button(footer, "取消", self.destroy, tracked=False).pack(side="right", padx=10)
        app._enable_keyboard_buttons(self)
        self.bind("<Escape>", lambda event: self.destroy())
        self.wait_visibility()
        self.grab_set()

    def _save(self):
        previous = self.app.batch_settings
        try:
            self.app.batch_settings = {"workers": int(self.workers.get()), "proxies": self.proxies.get("1.0", "end-1c")}
            self.app.batch_connections()
            save_json(ROOT / "batch_options.json", self.app.batch_settings)
        except (ValueError, OSError) as error:
            self.app.batch_settings = previous
            messagebox.showerror("并发配置", str(error), parent=self)
            return
        self.destroy()


class ConnectionDialog(ctk.CTkToplevel):
    def __init__(self, app):
        super().__init__(app)
        if os.name == "nt" and APP_ICON.exists():
            self.iconbitmap(str(APP_ICON))
        self.app = app
        self.title("连接与代理")
        self.geometry("740x730")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["background"])
        self.transient(app)
        settings = app.connection_settings
        self.values = {key: tk.StringVar(self, value=settings[key]) for key in ("browser", "proxy_mode", "proxy", "proxy_api", "proxy_scheme", "local_proxy")}
        self.chain_local = tk.BooleanVar(self, value=settings["chain_local"])
        self.mail_use_proxy = tk.BooleanVar(self, value=settings["mail_use_proxy"])
        self.retry_attempts = tk.StringVar(self, value=str(settings.get("retry_attempts", 5)))
        outer = ctk.CTkFrame(self, fg_color="transparent")
        outer.pack(fill="both", expand=True, padx=25, pady=22)
        ctk.CTkLabel(outer, text="连接与代理", text_color=COLORS["text"], font=("Microsoft YaHei UI", 23, "bold")).pack(anchor="w", pady=(0, 17))
        panel = ctk.CTkFrame(outer, fg_color="white", corner_radius=14, border_width=1, border_color=COLORS["border"])
        panel.pack(fill="both", expand=True)
        form = ctk.CTkFrame(panel, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=21, pady=18)
        form.columnconfigure(0, weight=1)
        ctk.CTkLabel(form, text="浏览器兼容模板", text_color="#66717E", font=("Microsoft YaHei UI", 12)).grid(row=0, column=0, sticky="w")
        browser = ctk.CTkOptionMenu(form, variable=self.values["browser"], values=["random", *BROWSER_PRESETS], height=38,
            corner_radius=8, fg_color="#F1F4F6", button_color="#E6ECEF", button_hover_color="#DCE5E8", text_color="#364650", font=("Microsoft YaHei UI", 12))
        browser.grid(row=1, column=0, sticky="ew", pady=(4, 3))
        ctk.CTkLabel(form, text="random 随机选择初始模板，连续两次 TLS 握手失败后切换兼容模板", text_color="#83909C", font=("Microsoft YaHei UI", 11)).grid(row=2, column=0, sticky="w", pady=(0, 12))
        self.proxy_modes = ctk.CTkSegmentedButton(form, values=["默认连接", "账号式代理", "提取 API"], command=self._choose_proxy_mode, height=36,
            corner_radius=8, fg_color="#F0F2F5", selected_color="#E1F1E8", selected_hover_color="#D6E9E0", unselected_color="#F0F2F5", unselected_hover_color="#E7ECF0", text_color="#42534C", font=("Microsoft YaHei UI", 12))
        self.proxy_modes.grid(row=3, column=0, sticky="ew")
        ctk.CTkLabel(form, text="代理地址 · 主机:端口、四段式或代理 URL", text_color="#66717E", font=("Microsoft YaHei UI", 12)).grid(row=4, column=0, sticky="w", pady=(13, 4))
        self.proxy_entry = self._entry(form, "proxy", masked=True)
        self.proxy_entry.grid(row=5, column=0, sticky="ew")
        ctk.CTkLabel(form, text="代理提取 API 地址", text_color="#66717E", font=("Microsoft YaHei UI", 12)).grid(row=6, column=0, sticky="w", pady=(11, 4))
        self.api_entry = self._entry(form, "proxy_api", masked=True)
        self.api_entry.grid(row=7, column=0, sticky="ew")
        protocol = ctk.CTkFrame(form, fg_color="transparent")
        protocol.grid(row=8, column=0, sticky="ew", pady=(12, 8))
        ctk.CTkLabel(protocol, text="动态代理协议", text_color="#66717E", font=("Microsoft YaHei UI", 12)).pack(side="left")
        self.scheme = ctk.CTkOptionMenu(protocol, variable=self.values["proxy_scheme"], values=["http", "https", "socks5", "socks5h"], height=32, width=116, fg_color="#F1F4F6", button_color="#E6ECEF", button_hover_color="#DCE5E8", text_color="#364650")
        self.scheme.pack(side="left", padx=12)
        ctk.CTkCheckBox(form, text="经本机代理连接动态代理", variable=self.chain_local, command=self._toggle, checkbox_width=19, checkbox_height=19, corner_radius=4, border_width=1, fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], text_color="#536271", font=("Microsoft YaHei UI", 12)).grid(row=9, column=0, sticky="w", pady=(4, 7))
        local = ctk.CTkFrame(form, fg_color="transparent")
        local.grid(row=10, column=0, sticky="ew")
        local.columnconfigure(0, weight=1)
        self.local_entry = self._entry(local, "local_proxy")
        self.local_entry.grid(row=0, column=0, sticky="ew")
        self.detect_button = ctk.CTkButton(local, text="自动识别", command=self._detect, width=100, height=38, corner_radius=8, fg_color="#E9F4EE", hover_color="#D9EDE2", text_color=COLORS["accent"], font=("Microsoft YaHei UI", 12))
        self.detect_button.grid(row=0, column=1, padx=(8, 0))
        self.detection_note = tk.StringVar(self, value="留空时，任务开始前自动识别本机 HTTP / SOCKS5 代理")
        ctk.CTkLabel(form, textvariable=self.detection_note, text_color="#83909C", font=("Microsoft YaHei UI", 11)).grid(row=11, column=0, sticky="w", pady=(4, 8))
        ctk.CTkCheckBox(form, text="接码 API 也使用此代理连接", variable=self.mail_use_proxy, checkbox_width=19, checkbox_height=19, corner_radius=4, border_width=1, fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], text_color="#536271", font=("Microsoft YaHei UI", 12)).grid(row=12, column=0, sticky="w")
        retry_row = ctk.CTkFrame(form, fg_color="transparent")
        retry_row.grid(row=13, column=0, sticky="ew", pady=(10, 0))
        ctk.CTkLabel(retry_row, text="连接尝试次数（含首次）", text_color="#66717E", font=("Microsoft YaHei UI", 12)).pack(side="left")
        ctk.CTkEntry(retry_row, textvariable=self.retry_attempts, width=75, height=34, corner_radius=8, border_width=1, border_color=COLORS["border"], fg_color="#FBFCFD", text_color=COLORS["text"]).pack(side="left", padx=10)
        footer = ctk.CTkFrame(outer, fg_color="transparent")
        footer.pack(fill="x", pady=(14, 0))
        ctk.CTkButton(footer, text="保存设置", command=self._save, height=42, width=120, corner_radius=9, fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], font=("Microsoft YaHei UI", 12, "bold")).pack(side="right")
        ctk.CTkButton(footer, text="取消", command=self.destroy, height=42, width=90, corner_radius=9, fg_color="#E8ECF0", hover_color="#DDE4E9", text_color="#5E6B78", font=("Microsoft YaHei UI", 12)).pack(side="right", padx=(0, 9))
        self._toggle()
        app._enable_keyboard_buttons(self)
        self.bind("<Escape>", lambda event: self.destroy())
        self.wait_visibility()
        self.grab_set()
        browser.focus_set()

    def destroy(self):
        self.grab_release()
        self.app.connection_button.focus_set()
        super().destroy()

    def _entry(self, parent, name, masked=False):
        entry = ctk.CTkEntry(parent, textvariable=self.values[name], show="•" if masked else "", height=38,
            corner_radius=8, border_width=1, border_color=COLORS["border"], fg_color="#FBFCFD", text_color=COLORS["text"], font=("Microsoft YaHei UI", 12))
        entry.bind("<FocusIn>", lambda event: entry.configure(border_color=COLORS["accent"], border_width=2), add=True)
        entry.bind("<FocusOut>", lambda event: entry.configure(border_color=COLORS["border"], border_width=1), add=True)
        return entry

    def _choose_proxy_mode(self, value):
        self.values["proxy_mode"].set({"默认连接": "default", "账号式代理": "fixed", "提取 API": "api"}[value])
        self._toggle()

    def _toggle(self):
        mode = self.values["proxy_mode"].get()
        self.proxy_modes.set({"default": "默认连接", "fixed": "账号式代理", "api": "提取 API"}[mode])
        self.proxy_entry.configure(state="normal" if mode == "fixed" else "disabled")
        self.api_entry.configure(state="normal" if mode == "api" else "disabled")
        local_state = "normal" if mode != "default" and self.chain_local.get() else "disabled"
        self.local_entry.configure(state=local_state)
        self.detect_button.configure(state=local_state)

    def _detect(self):
        try:
            proxy = detect_local_proxy()
            self.values["local_proxy"].set(proxy)
            self.detection_note.set("已识别本机代理，任务开始时会验证代理链连接")
        except (OSError, ValueError) as error:
            messagebox.showerror("本机代理", str(error), parent=self)

    def _save(self):
        settings = {key: value.get() for key, value in self.values.items()}
        settings.update(chain_local=self.chain_local.get(), mail_use_proxy=self.mail_use_proxy.get())
        try:
            settings["retry_attempts"] = int(self.retry_attempts.get())
            validate_settings(settings)
            save_json(ROOT / "connection.json", settings)
        except (OSError, ValueError) as error:
            messagebox.showerror("连接设置", str(error), parent=self)
            return
        self.app.connection_settings = settings
        self.app._update_connection_note()
        self.destroy()


def main():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("AccountTool.Desktop")
    app = AccountTool()
    app.mainloop()


if __name__ == "__main__":
    main()
