import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from success_records import BACKUP_SUFFIX, migrate_success_records, normalize_result_line, normalize_success_text


class SuccessRecordTests(unittest.TestCase):
    def test_preserves_password_hyphens_and_dotted_passwords(self):
        email = "local-name@sub.my-domain.test"
        for password in ("normal-password", "---leading", "trailing-", "with----more----", "with.dots-and-hyphens"):
            with self.subTest(password=password):
                expected = "----".join((email, password, "SECRET"))
                self.assertEqual(normalize_result_line("-".join((email, password, "SECRET")), email), expected)
                self.assertEqual(normalize_result_line(expected, email), expected)

    def test_ambiguous_email_boundary_uses_known_destination(self):
        original = "name@example.com-part.example-password-SECRET"
        self.assertEqual(normalize_result_line(original), original)
        self.assertEqual(normalize_success_text(original + "\r\n", ("name@example.com",)),
                         "name@example.com----part.example-password----SECRET\r\n")

    def test_migrates_all_result_copies_with_backups_and_is_repeatable(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        (root / "state").mkdir()
        (root / "batches").mkdir()
        email = "new@example.com"
        old = email + "-password-with-hyphens-SECRET"
        expected = email + "----password-with-hyphens----SECRET"
        state = {"target_email": email, "result_line": old, "current_credentials": old, "stage": "complete"}
        batch = {"rows": [{"target": email, "status": "success", "result": old}]}
        files = {root / "success.txt": old + "\n", root / "state" / "test.json": json.dumps(state),
                 root / "batches" / "test.json": json.dumps(batch)}
        for path, text in files.items():
            path.write_text(text, encoding="utf-8")
        self.assertEqual(migrate_success_records(root), (3, 4))
        self.assertEqual((root / "success.txt").read_text(encoding="utf-8"), expected + "\n")
        converted = json.loads((root / "state" / "test.json").read_text(encoding="utf-8"))
        self.assertEqual(converted["result_line"], expected)
        self.assertEqual(converted["current_credentials"], expected)
        converted = json.loads((root / "batches" / "test.json").read_text(encoding="utf-8"))
        self.assertEqual(converted["rows"][0]["result"], expected)
        for path, text in files.items():
            self.assertEqual(path.with_name(path.name + BACKUP_SUFFIX).read_text(encoding="utf-8"), text)
        self.assertEqual(migrate_success_records(root), (0, 0))
