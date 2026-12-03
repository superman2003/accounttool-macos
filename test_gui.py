import json
import tempfile
import threading
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch

import account_tool_gui as gui
import change_email_2fa as change
import protocol_common as common
from test_protocol import FakeBackend


SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class PasteTests(unittest.TestCase):
    def test_trailing_password_hyphen_is_preserved_in_single_and_combined_paste(self):
        account = f"old@example.com----password-----{SECRET}"
        target = "new@example.com----https://mail.example/code"
        for suffix in ("", "    " + target, "\n" + target, "----" + target):
            parsed = gui.parse_pasted_fields(account + suffix)
            self.assertEqual(parsed["password"], "password-")
            self.assertEqual(parsed["totp_secret"], SECRET)

    def test_account_target_and_combined_paste(self):
        account = f"old@example.com----p-a-s-s----{SECRET}"
        target = "new@example.com----https://mail.example/code?uid=example"
        self.assertEqual(gui.parse_pasted_fields(account)["password"], "p-a-s-s")
        self.assertEqual(gui.parse_pasted_fields(target)["target_email"], "new@example.com")
        for separator in ("    ", "\n", "----"):
            values = gui.parse_pasted_fields(account + separator + target)
            self.assertEqual(values["totp_secret"], SECRET)
            self.assertEqual(values["target_email"], "new@example.com")

    def test_invalid_paste_and_invalid_token(self):
        with self.assertRaises(common.OperationError):
            gui.parse_pasted_fields("incomplete")
        with self.assertRaises(common.OperationError):
            common.parse_token('{"access_token": 123}')


class GUItests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        for target in (gui, common):
            replacement = patch.object(target, "ROOT", self.root)
            replacement.start()
            self.addCleanup(replacement.stop)
        selection = patch("target_pool.secrets.SystemRandom.sample", side_effect=lambda values, count: list(values)[:count])
        selection.start()
        self.addCleanup(selection.stop)
        self.app = gui.AccountTool()
        self.app.withdraw()
        self.app.update_idletasks()
        self.addCleanup(self.app.destroy)
        self.addCleanup(self.temporary.cleanup)

    def fill(self):
        self.app.apply_fields({
            "email": "old@example.com", "password": "test-password", "totp_secret": SECRET,
            "target_email": "new@example.com", "code_api": "https://mail.example/code",
        })

    def wait_for_worker(self):
        deadline = time.monotonic() + 5
        while self.app.busy and time.monotonic() < deadline:
            self.app.update()
            time.sleep(0.02)
        self.assertFalse(self.app.busy)

    def test_initial_fields_are_empty_and_sensitive_fields_masked(self):
        self.assertTrue(all(not value.get() for value in self.app.fields.values()))
        self.assertEqual(self.app.password_entry.cget("show"), "•")
        self.assertEqual(self.app.secret_entry.cget("show"), "•")

    def test_clipboard_fill_works_without_changing_password(self):
        text = f"old@example.com----test-password----{SECRET}    new@example.com----https://mail.example/code"
        with patch.object(self.app, "clipboard_get", return_value=text):
            self.app.fill_clipboard()
        self.assertEqual(self.app.fields["password"].get(), "test-password")
        self.assertEqual(self.app.fields["target_email"].get(), "new@example.com")
        self.assertFalse(self.app.fields["paste"].get())

    def test_login_runs_in_worker_and_reenables_controls(self):
        self.fill()
        main_thread = threading.get_ident()

        def fake_login(account):
            self.assertNotEqual(threading.get_ident(), main_thread)
            return {"access_token": "dummy-at", "email": account["email"]}

        with patch.object(gui, "acquire_token", side_effect=fake_login):
            self.app.start("login")
            self.assertTrue(self.app.busy)
            self.assertEqual(self.app.start_button.cget("state"), "disabled")
            self.wait_for_worker()
        self.assertEqual(self.app.status.get(), "登录成功")
        self.assertEqual(self.app.start_button.cget("state"), "normal")
        self.assertEqual(json.loads(self.app.fields["token"].get())["access_token"], "dummy-at")

    def test_existing_at_mode_validates_and_uses_pasted_token(self):
        self.fill()
        self.app.mode.set("token")
        self.app._mode_changed()
        self.app.fields["token"].set("Bearer dummy-at")
        self.assertEqual(self.app.login_button.cget("state"), "disabled")
        payload = self.app.snapshot("change")
        self.assertEqual(payload["token"]["original_email"], "old@example.com")
        self.assertEqual(payload["token"]["access_token"], "Bearer dummy-at")

    def test_failed_login_records_reason_and_does_not_show_success(self):
        self.fill()
        with patch.object(gui, "acquire_token", side_effect=common.OperationError("service blocked", "blocked")):
            self.app.start("change")
            self.wait_for_worker()
        self.assertIn("请求受阻", self.app.status.get())
        entry = json.loads((self.root / "operations.jsonl").read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(entry["status"], "blocked")
        self.assertEqual(entry["reason"], "service blocked")
        self.assertFalse((self.root / "success.txt").exists())

    def test_history_tolerates_incomplete_and_non_object_lines(self):
        (self.root / "operations.jsonl").write_text('[]\n{"invalid"\n{"status":"blocked","reason":"cooldown"}\n', encoding="utf-8")
        self.app.refresh_history()
        self.assertEqual(len(self.app.history_tree.get_children()), 1)

    def test_invalid_inputs_show_a_message_before_starting_worker(self):
        with patch.object(gui.messagebox, "showerror") as error:
            self.app.start("change")
        error.assert_called_once()
        self.assertFalse(self.app.busy)
        self.assertIsNone(self.app.worker)

    def test_latest_log_has_visible_text_instead_of_a_trailing_blank_line(self):
        self.app._append_log("first step")
        self.app._append_log("latest step\n")
        text = self.app.log_text.get("1.0", "end-1c")
        self.assertIn("first step", text)
        self.assertTrue(text.endswith("latest step"))

    def test_minimum_window_height_preserves_log_area_in_both_modes(self):
        self.app.geometry("1000x800")
        self.app.deiconify()
        for mode in ("account", "token"):
            with self.subTest(mode=mode):
                self.app.mode.set(mode)
                self.app._mode_changed()
                self.app.update()
                self.app._append_log("visible progress " + mode)
                self.app.update_idletasks()
                self.assertGreaterEqual(self.app.log_text.winfo_height(), 120)
                self.assertIsNotNone(self.app.log_text.dlineinfo("end-1c"))
                self.assertGreater(self.app.form_content.winfo_height(), self.app.form_canvas.winfo_height())
                self.app.form_canvas.yview_moveto(1)
                self.app.update_idletasks()
                self.assertGreater(self.app.form_canvas.yview()[0], 0)

    def test_log_panel_keeps_full_height_as_form_scrolls(self):
        self.app.geometry("1000x720")
        self.app.deiconify()
        self.app.update()
        log_y = self.app.log_text.winfo_rooty()
        log_height = self.app.log_text.winfo_height()
        self.app.form_canvas.yview_moveto(1)
        self.app.update_idletasks()
        self.assertEqual(self.app.log_text.winfo_rooty(), log_y)
        self.assertEqual(self.app.log_text.winfo_height(), log_height)
        self.assertGreater(log_height, 400)

    def test_keyboard_focus_reveals_offscreen_field_and_changes_border(self):
        self.app.geometry("1000x720")
        self.app.deiconify()
        self.app.update()
        field = self.app.fields["code_api"]
        control = next(entry for entry in self.app.form_controls if isinstance(entry, gui.ctk.CTkEntry) and str(entry.cget("textvariable")) == str(field))
        self.app.form_canvas.yview_moveto(0)
        self.app._reveal_field(control)
        self.app.update_idletasks()
        top = control.winfo_rooty()
        view_top = self.app.form_canvas.winfo_rooty()
        self.assertGreaterEqual(top, view_top)
        self.assertLessEqual(top + control.winfo_height(), view_top + self.app.form_canvas.winfo_height())

    def test_navigation_buttons_can_be_activated_from_keyboard(self):
        self.app.deiconify()
        self.app.update()
        label = next(child for child in self.app.navigation[1].winfo_children() if isinstance(child, tk.Label))
        self.assertTrue(label.cget("takefocus"))
        label.focus_force()
        self.app.update()
        label.event_generate("<Return>")
        self.app.update()
        self.assertEqual(self.app.tabs.index(self.app.tabs.select()), 1)

    def test_change_workflow_uses_protocol_job_and_saves_verified_result(self):
        self.fill()
        backend = FakeBackend()
        token = {"access_token": "dummy-at", "email": "old@example.com", "user_id": "user-1"}
        with (
            patch.object(gui, "acquire_token", return_value=token),
            patch.object(change, "ROOT", self.root),
            patch.object(change, "Backend", return_value=backend),
            patch.object(change, "Mailbox") as mailbox,
            patch.object(change, "fresh_totp", return_value="123456"),
            patch.object(change, "login", return_value={
                "access_token": "new-at", "email": "new@example.com", "user_id": "user-1", "authenticated_factor_id": "new-factor",
            }),
        ):
            mailbox.return_value.latest.return_value = None
            mailbox.return_value.wait.return_value = "123456"
            self.app.start("change")
            self.wait_for_worker()
        self.assertEqual(self.app.status.get(), "全部成功")
        result = (self.root / "success.txt").read_text(encoding="utf-8")
        self.assertEqual(result.strip(), f"new@example.com----test-password----{SECRET}")
        self.assertEqual(self.app.result_text.get("1.0", "end-1c"), result)
        self.app.copy_results()
        self.assertEqual(self.app.clipboard_get(), result)

    def test_server_cooldown_is_visible_in_history(self):
        self.fill()
        backend = FakeBackend()
        backend.fail_at = "accounts/change_email/begin"
        token = {"access_token": "dummy-at", "email": "old@example.com", "user_id": "user-1"}
        with (
            patch.object(gui, "acquire_token", return_value=token),
            patch.object(change, "ROOT", self.root),
            patch.object(change, "Backend", return_value=backend),
            patch.object(change, "Mailbox") as mailbox,
        ):
            mailbox.return_value.latest.return_value = None
            self.app.start("change")
            self.wait_for_worker()
        self.assertIn("请求受阻", self.app.status.get())
        self.assertIn("24-hour cooldown", self.app.log_text.get("1.0", "end"))
        self.assertFalse((self.root / "success.txt").exists())
        self.assertEqual(backend.writes, ["accounts/change_email/begin"])

    def test_proxy_dialog_detects_and_saves_chained_proxy_configuration(self):
        dialog = gui.ConnectionDialog(self.app)
        dialog.values["proxy_mode"].set("fixed")
        dialog.values["proxy"].set("proxy.example:3010:username:password")
        dialog._toggle()
        with patch.object(gui, "detect_local_proxy", return_value="http://127.0.0.1:7890"):
            dialog._detect()
        self.assertEqual(dialog.values["local_proxy"].get(), "http://127.0.0.1:7890")
        dialog._save()
        saved = json.loads((self.root / "connection.json").read_text(encoding="utf-8"))
        self.assertTrue(saved["chain_local"])
        self.assertEqual(saved["proxy_mode"], "fixed")

    def fill_batch(self):
        self.app._set_batch_list("accounts", "\n".join(
            f"old{number}@example.com----test-password----{SECRET}" for number in range(1, 4)
        ))
        self.app._set_batch_list("targets", "\n".join(
            f"new{number}@example.com----https://mail.example/code?uid={number}" for number in range(1, 4)
        ))
        self.app.preview_batch()

    def test_batch_clipboard_imports_update_each_list_independently(self):
        accounts = f"old@example.com----test-password----{SECRET}"
        targets = "new@example.com----https://mail.example/code?uid=test"
        with patch.object(self.app, "clipboard_get", side_effect=[accounts, targets]):
            self.app.paste_batch_list("accounts")
            self.assertEqual(self.app._batch_texts(), (accounts, ""))
            self.app.paste_batch_list("targets")
        self.assertEqual(self.app._batch_texts(), (accounts, targets))
        self.assertEqual(self.app.batch_counts["accounts"].get(), "1 条")
        self.assertEqual(self.app.batch_counts["targets"].get(), "1 条")

    def test_batch_file_import_only_updates_selected_list(self):
        self.fill_batch()
        accounts = self.app._batch_texts()[0]
        path = self.root / "targets.txt"
        path.write_text("\ufeffreplacement@example.com----https://mail.example/code", encoding="utf-8")
        with patch.object(gui.filedialog, "askopenfilename", return_value=str(path)):
            self.app.import_batch_file("targets")
        self.assertEqual(self.app._batch_texts()[0], accounts)
        self.assertTrue(self.app._batch_texts()[1].startswith("replacement@example.com"))
        self.assertIn("重新校验", self.app.batch_note.get())

    def test_batch_insufficient_available_mailboxes_prevents_preview(self):
        self.app._set_batch_list("accounts", "\n".join(
            f"old{number}@example.com----test-password----{SECRET}" for number in range(2)
        ))
        self.app._set_batch_list("targets", "new@example.com----https://mail.example/code")
        with patch.object(gui.messagebox, "showerror") as error:
            self.app.preview_batch()
        error.assert_called_once()
        self.assertIsNone(self.app.batch_snapshot)
        self.assertFalse(self.app.batch_tasks)

    def test_batch_preview_shows_pairings_and_keeps_credentials_out_of_table(self):
        self.fill_batch()
        self.assertEqual(len(self.app.batch_tree.get_children()), 3)
        for index in range(3):
            values = self.app.batch_tree.item(str(index), "values")
            self.assertEqual(values[1:3], (f"old{index + 1}@example.com", f"new{index + 1}@example.com"))
            self.assertNotIn("test-password", str(values))
            self.assertNotIn(SECRET, str(values))
            self.assertNotIn("https://", str(values))

    def test_editing_batch_lists_requires_new_preview(self):
        self.fill_batch()
        self.app._set_batch_list("targets", self.app._batch_texts()[1].replace("new1", "replacement"))
        with patch.object(gui.messagebox, "showerror") as error:
            self.app.start_batch()
        error.assert_called_once()
        self.assertFalse(self.app.busy)
        self.assertIsNone(self.app.worker)

    def test_batch_inputs_table_and_start_button_fit_minimum_window_size(self):
        self.app.geometry("1000x720")
        self.app.tabs.select(2)
        self.app.deiconify()
        self.app.update()
        for editor in (self.app.batch_accounts_text, self.app.batch_targets_text):
            self.assertGreaterEqual(editor.winfo_height(), 80)
        self.assertGreaterEqual(self.app.batch_tree.winfo_height(), 100)
        bottom = self.app.batch_start_button.winfo_rooty() + self.app.batch_start_button.winfo_height()
        self.assertLessEqual(bottom, self.app.winfo_rooty() + self.app.winfo_height())

    def test_batch_worker_runs_sequentially_with_distinct_token_paths_and_continues_after_failure(self):
        self.fill_batch()
        calls = []
        main_thread = threading.get_ident()

        def perform(action, payload, progress):
            self.assertNotEqual(threading.get_ident(), main_thread)
            calls.append(payload)
            progress("test step")
            if len(calls) == 2:
                return {"ok": False, "status": "blocked", "reason": "cannot change mailbox"}
            return {"ok": True}

        with patch.object(self.app, "_perform_task", side_effect=perform):
            self.app.start_batch()
            self.assertTrue(self.app.busy)
            self.assertEqual(self.app.batch_accounts_text.cget("state"), "disabled")
            self.wait_for_worker()
        self.assertEqual([(item["account"]["email"], item["target"]["email"]) for item in calls], [
            (f"old{number}@example.com", f"new{number}@example.com") for number in range(1, 4)
        ])
        self.assertEqual(len({item["token_path"] for item in calls}), 3)
        self.assertTrue(all(item["token_path"].parent == self.root / "state" and item["resume"] for item in calls))
        self.assertEqual([item["status"] for item in self.app.batch_states], ["success", "blocked", "success"])
        self.assertEqual(self.app.batch_tree.set("1", "detail"), "cannot change mailbox")
        self.assertEqual(self.app.batch_accounts_text.cget("state"), "normal")
        self.assertIn("成功 2 组", self.app.batch_summary.get())
        self.assertIn("失败 1 组", self.app.batch_summary.get())

    def test_retry_subset_stays_in_original_time_named_batch_and_updates_counts(self):
        self.fill_batch()
        def perform(action, payload, progress):
            account = payload["account"]["email"]
            target = payload["target"]
            self.app.target_pool.reserve(account, target)
            if account == "old2@example.com":
                outcome = {"ok": False, "status": "failed", "reason": "TLS failed", "email_changed": False}
            else:
                outcome = {"ok": True, "result": target["email"] + "-password-newsecret"}
            self.app.target_pool.finish(account, target, outcome)
            return outcome
        with patch.object(self.app, "_perform_task", side_effect=perform):
            self.app.start_batch()
            self.wait_for_worker()
        batch_id = self.app.current_batch["id"]
        batch_name = self.app.current_batch["name"]
        self.assertIn("成功 2 组", self.app.batch_summary.get())
        self.assertIn("失败 1 组", self.app.batch_summary.get())
        self.app._set_batch_list("accounts", f"old2@example.com----test-password----{SECRET}")
        self.app.preview_batch()
        self.assertEqual(self.app.current_batch["id"], batch_id)
        def success(action, payload, progress):
            outcome = {"ok": True, "result": payload["target"]["email"] + "-password-newsecret"}
            self.app.target_pool.reserve(payload["account"]["email"], payload["target"])
            self.app.target_pool.finish(payload["account"]["email"], payload["target"], outcome)
            return outcome
        with patch.object(self.app, "_perform_task", side_effect=success):
            self.app.start_batch()
            self.wait_for_worker()
        batches = self.app.batch_history.batches()
        self.assertEqual(len(batches), 1)
        self.assertEqual(batches[0]["counts"]["success"], 3)
        self.assertEqual(batches[0]["counts"]["failed"], 0)
        self.assertEqual(batches[0]["name"], batch_name)
        self.assertIn("总数 3 组", self.app.batch_summary.get())
        self.assertIn("成功 3 组", self.app.batch_summary.get())
        self.assertIn("失败 0 组", self.app.batch_summary.get())
        self.app.result_scope.set(batch_name)
        self.app._render_results()
        display = self.app.result_text.get("1.0", "end-1c")
        self.assertIn(batch_name, display)
        self.assertIn("成功 3 组", display)
        self.app.copy_batch_results()
        self.assertEqual(len(self.app.clipboard_get().splitlines()), 3)
        self.assertNotIn(batch_name, self.app.clipboard_get())

    def test_legacy_results_are_displayed_and_copied_with_four_hyphens(self):
        legacy = "legacy@example.com-password-secret\n"
        (self.root / "success.txt").write_text(legacy, encoding="utf-8")
        self.fill_batch()
        with patch.object(self.app, "_perform_task", return_value={"ok": False, "status": "blocked", "reason": "HTTP 403"}):
            self.app.start_batch()
            self.wait_for_worker()
        self.app.refresh_history()
        self.assertIn("历史未分批", self.app.result_text.get("1.0", "end-1c"))
        self.assertIn("legacy@example.com----password----secret", self.app.result_text.get("1.0", "end-1c"))
        self.app.copy_results()
        self.assertEqual(self.app.clipboard_get(), "legacy@example.com----password----secret\n")

    def test_batch_stop_preserves_remaining_jobs_for_continuation(self):
        self.fill_batch()
        first_started = threading.Event()
        release_first = threading.Event()
        calls = []

        def perform(action, payload, progress):
            calls.append(payload["account"]["email"])
            first_started.set()
            if not release_first.wait(3):
                return {"ok": False, "status": "failed", "reason": "test timeout"}
            return {"ok": True}

        with patch.object(self.app, "_perform_task", side_effect=perform):
            self.app.start_batch()
            try:
                self.assertTrue(first_started.wait(2))
                self.app.stop_batch()
            finally:
                release_first.set()
            self.wait_for_worker()
            self.assertEqual(calls, ["old1@example.com"])
            self.assertEqual([item["status"] for item in self.app.batch_states], ["success", "pending", "pending"])
            self.app.start_batch()
            self.wait_for_worker()
        self.assertEqual(calls, [f"old{number}@example.com" for number in range(1, 4)])
        self.assertTrue(all(item["status"] == "success" for item in self.app.batch_states))

    def test_batch_busy_lock_keeps_jobs_pending_and_reenables_controls(self):
        self.fill_batch()
        with patch.object(self.app, "_perform_task", return_value={"ok": False, "status": "busy", "reason": "another process is running"}) as perform:
            self.app.start_batch()
            self.wait_for_worker()
        perform.assert_called_once()
        self.assertTrue(all(item["status"] == "pending" for item in self.app.batch_states))
        self.assertEqual(self.app.batch_start_button.cget("state"), "normal")
        self.assertIn("已停止", self.app.batch_note.get())

    def test_batch_accepts_more_destinations_than_original_accounts(self):
        self.app._set_batch_list("accounts", f"old@example.com----test-password----{SECRET}")
        self.app._set_batch_list("targets", "\n".join(
            f"new{number}@example.com----https://mail.example/code" for number in range(5)
        ))
        self.app.preview_batch()
        self.assertEqual(len(self.app.batch_tasks), 1)
        self.assertEqual(len(self.app.target_pool.entries()), 5)
        self.app._set_batch_list("targets", "")
        self.app.preview_batch()
        self.assertEqual(len(self.app.batch_tasks), 1)

    def test_parallel_slots_overlap_and_keep_one_proxy_per_slot(self):
        self.fill_batch()
        self.app.batch_settings = {"workers": 2, "proxies": "proxy-one.example:8080:u:p\nproxy-two.example:8080:u:p"}
        barrier = threading.Barrier(2)
        guard = threading.Lock()
        calls = []
        per_thread = {}
        def perform(action, payload, progress):
            with guard:
                calls.append(payload["account"]["email"])
                first_two = len(calls) <= 2
                per_thread.setdefault(threading.get_ident(), set()).add(payload["connection"]["proxy"])
            if first_two:
                barrier.wait(3)
            return {"ok": True}
        with patch.object(self.app, "_perform_task", side_effect=perform):
            self.app.start_batch()
            self.wait_for_worker()
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(per_thread), 2)
        self.assertTrue(all(len(proxies) == 1 for proxies in per_thread.values()))
        self.assertEqual(len(set.union(*per_thread.values())), 2)
        self.assertTrue(all(item["status"] == "success" for item in self.app.batch_states))

    def test_parallel_protocol_workflows_save_independent_recovery_and_results(self):
        self.app._set_batch_list("accounts", "\n".join(
            f"old{number}@example.com----test-password----{SECRET}" for number in range(2)
        ))
        self.app._set_batch_list("targets", "\n".join(
            f"new{number}@example.com----https://mail.example/code" for number in range(2)
        ))
        self.app.preview_batch()
        self.app.batch_settings = {"workers": 2, "proxies": "proxy-one.example:8080:u:p\nproxy-two.example:8080:u:p"}
        self.app.connection_settings["chain_local"] = False
        barrier = threading.Barrier(2)
        backends = {}
        def acquire(account, output, save_default_text):
            self.assertFalse(save_default_text)
            barrier.wait(3)
            return {"access_token": "dummy-at", "email": account["email"], "original_email": account["email"], "user_id": "user-1"}
        def backend(token):
            original = token["original_email"]
            if original not in backends:
                instance = FakeBackend()
                instance.email = original
                backends[original] = instance
            return backends[original]
        def login(email, password, secret):
            return {"access_token": "new-at", "email": email, "user_id": "user-1", "authenticated_factor_id": "new-factor"}
        with patch.object(gui, "acquire_token", side_effect=acquire), patch.object(gui.Mailbox, "unavailable_before_change", return_value=False), patch.object(change, "ROOT", self.root), patch.object(change, "Backend", side_effect=backend), patch.object(change, "Mailbox") as mailbox, patch.object(change, "fresh_totp", return_value="123456"), patch.object(change, "login", side_effect=login):
            mailbox.return_value.latest.return_value = None
            mailbox.return_value.wait.return_value = "123456"
            self.app.start_batch()
            self.wait_for_worker()
        self.assertTrue(all(item["status"] == "success" for item in self.app.batch_states))
        self.assertEqual(len((self.root / "success.txt").read_text(encoding="utf-8").splitlines()), 2)
        self.assertTrue(all(instance.logged_out for instance in backends.values()))
        self.assertEqual(len(list((self.root / "state").glob("*.at.json"))), 2)
        self.assertTrue(all(item["status"] == "used" for item in self.app.target_pool.entries().values()))

    def test_parallel_settings_require_distinct_proxy_for_each_slot(self):
        for proxies in ("", "proxy.example:8080:u:p", "proxy.example:8080:u:p\nproxy.example:8080:u:p"):
            self.app.batch_settings = {"workers": 2, "proxies": proxies}
            with self.assertRaises(ValueError):
                self.app.batch_connections()

    def test_batch_settings_dialog_saves_worker_count_and_separate_proxy_rows(self):
        dialog = gui.BatchSettingsDialog(self.app)
        dialog.workers.set("2")
        dialog.proxies.delete("1.0", "end")
        dialog.proxies.insert("1.0", "proxy-one.example:8080:u:p\nproxy-two.example:8080:u:p")
        dialog._save()
        settings = json.loads((self.root / "batch_options.json").read_text(encoding="utf-8"))
        self.assertEqual(settings["workers"], 2)
        self.assertEqual(len(settings["proxies"].splitlines()), 2)
        self.assertEqual(len(self.app.batch_connections()), 2)

    def test_linked_destination_error_is_persisted_and_shown_in_pool(self):
        self.fill_batch()
        task = self.app.batch_tasks[0]
        backend = FakeBackend()
        backend.email = task["account"]["email"]
        original_post = backend.post
        def post(path, payload):
            if path == "accounts/change_email/begin":
                raise common.OperationError("Email already linked to another account", "blocked", 403)
            return original_post(path, payload)
        backend.post = post
        payload = {
            **task, "token": None, "mode": "account", "pool": True,
            "timeout": 180, "connection": dict(gui.DEFAULT_SETTINGS),
            "token_path": self.root / "state" / "pool-test.at.json", "resume": True,
        }
        token = {"access_token": "dummy-at", "original_email": backend.email, "email": backend.email, "user_id": "user-1"}
        with patch.object(gui, "acquire_token", return_value=token), patch.object(gui.Mailbox, "unavailable_before_change", return_value=False), patch.object(change, "ROOT", self.root), patch.object(change, "Backend", return_value=backend), patch.object(change, "Mailbox") as mailbox:
            mailbox.return_value.latest.return_value = None
            outcome = self.app._perform_task("change", payload, lambda text: None)
        self.assertTrue(outcome["target_linked"])
        self.assertEqual(outcome["http_status"], 403)
        self.assertIn("请求向目的邮箱发送验证码", outcome["reason"])
        self.assertEqual(self.app.target_pool.entries()[task["target"]["email"]]["status"], "linked")

    def test_mailbox_preflight_excludes_602_before_login_and_skips_uncertain_recovery(self):
        self.fill_batch()
        task = self.app.batch_tasks[0]
        payload = {
            **task, "token": None, "mode": "account", "pool": True,
            "timeout": 180, "connection": dict(gui.DEFAULT_SETTINGS),
            "token_path": self.root / "state" / "preflight.at.json", "resume": True,
        }
        with patch.object(common.HTTP, "request") as probe, patch.object(gui, "acquire_token") as acquire:
            probe.return_value.json.return_value = {"error": {"code": "602"}}
            outcome = self.app._perform_task("change", payload, lambda text: None)
        acquire.assert_not_called()
        probe.assert_called_once_with("GET", task["target"]["code_api"], timeout=8, retry_attempts=1)
        self.assertIn("目的邮箱已自动剔除", outcome["reason"])
        self.assertEqual(self.app.target_pool.entries()[task["target"]["email"]]["status"], "unavailable")

        task = self.app.batch_tasks[1]
        account, target = task["account"]["email"], task["target"]
        self.app.target_pool.reserve(account, target)
        self.app.target_pool.finish(account, target, {
            "ok": False, "status": "uncertain", "email_changed": None, "reason": "待确认",
        })
        with patch.object(common.HTTP, "request") as probe, patch.object(gui, "acquire_token", side_effect=common.OperationError("test login blocked")) as acquire:
            self.app._perform_task("change", {**payload, **task}, lambda text: None)
        probe.assert_not_called()
        acquire.assert_called_once()
        self.assertEqual(self.app.target_pool.entries()[target["email"]]["status"], "uncertain")

    def test_batch_resume_loads_only_the_task_token(self):
        self.fill_batch()
        payload = {
            "account": self.app.batch_tasks[0]["account"], "target": self.app.batch_tasks[0]["target"],
            "mode": "account", "token": None, "timeout": 180, "connection": dict(gui.DEFAULT_SETTINGS),
            "token_path": self.root / "state" / "test.at.json", "resume": True,
        }
        saved_token = {"access_token": "saved-at", "original_email": "old1@example.com"}
        common.save_json(payload["token_path"], saved_token)
        with patch.object(gui, "acquire_token") as acquire, patch.object(gui, "ChangeJob") as job_class:
            job = job_class.return_value
            job.state = {"result_line": "saved-result"}
            job.token = saved_token
            outcome = self.app._perform_task("change", payload, lambda text: None)
        acquire.assert_not_called()
        self.assertTrue(outcome["ok"])
        self.assertEqual(job_class.call_args.args[0], saved_token)
        self.assertEqual(job_class.call_args.kwargs["token_path"], payload["token_path"])

    def test_batch_resume_rejects_another_accounts_token_and_records_failure(self):
        self.fill_batch()
        payload = {
            "account": self.app.batch_tasks[0]["account"], "target": self.app.batch_tasks[0]["target"],
            "mode": "account", "token": None, "timeout": 180, "connection": dict(gui.DEFAULT_SETTINGS),
            "token_path": self.root / "state" / "test.at.json", "resume": True,
        }
        common.save_json(payload["token_path"], {"access_token": "other-at", "original_email": "other@example.com"})
        with patch.object(gui, "acquire_token") as acquire, patch.object(gui, "ChangeJob") as job_class:
            outcome = self.app._perform_task("change", payload, lambda text: None)
        acquire.assert_not_called()
        job_class.assert_not_called()
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["status"], "blocked")
        entry = json.loads((self.root / "operations.jsonl").read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(entry["account"], "old1@example.com")
        self.assertEqual(entry["target_email"], "new1@example.com")
        self.assertEqual(entry["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
