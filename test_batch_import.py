import unittest

from batch_import import parse_batch_lists
from protocol_common import OperationError


SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class BatchImportTests(unittest.TestCase):
    def account(self, email="old@example.com", password="test-password", secret=SECRET):
        return f"{email}----{password}----{secret}"

    def target(self, email="new@example.com", api="https://mail.example/code?uid=test"):
        return f"{email}----{api}"

    def test_separate_lists_pair_nonempty_rows_and_keep_source_line_numbers(self):
        accounts = "\ufeff\n" + self.account("first@example.com") + "\n\n" + self.account("second@example.com")
        targets = self.target("dest-one@example.com") + "\n\n" + self.target("dest-two@example.com")
        tasks = parse_batch_lists(accounts, targets)
        self.assertEqual([(task["account"]["email"], task["target"]["email"]) for task in tasks], [
            ("first@example.com", "dest-one@example.com"),
            ("second@example.com", "dest-two@example.com"),
        ])
        self.assertEqual([(task["account_line"], task["target_line"]) for task in tasks], [(2, 1), (4, 3)])

    def test_preserves_password_and_api_contents(self):
        password = "  p-a-ss \t "
        api = "https://mail.example/code?uid=part----rest&value=test"
        task = parse_batch_lists(self.account(" OLD@example.com ", password, SECRET.lower()), self.target(api=api))[0]
        self.assertEqual(task["account"]["password"], password)
        self.assertEqual(task["account"]["email"], "old@example.com")
        self.assertEqual(task["account"]["totp_secret"], SECRET)
        self.assertEqual(task["target"]["code_api"], api)

    def test_password_leading_and_trailing_hyphens_are_preserved(self):
        for password in ("password-", "-password", "-password-", "password--", "part----part-"):
            with self.subTest(password=password):
                task = parse_batch_lists(self.account(password=password), self.target())[0]
                self.assertEqual(task["account"]["password"], password)
                self.assertEqual(task["account"]["totp_secret"], SECRET)

    def test_requires_both_lists_and_equal_counts(self):
        for accounts, targets in (("", ""), (self.account(), ""), ("", self.target()),
                                  (self.account() + "\n" + self.account("other@example.com"), self.target())):
            with self.subTest(accounts=bool(accounts), targets=bool(targets)):
                with self.assertRaises(OperationError):
                    parse_batch_lists(accounts, targets)

    def test_rejects_malformed_account_rows_without_echoing_secrets(self):
        for row in ("incomplete", self.account(secret="invalid-secret"), self.account(password=""), self.account(email="invalid")):
            with self.subTest(row_type=row.count("----")):
                with self.assertRaises(OperationError) as raised:
                    parse_batch_lists("\n" + row, self.target())
                self.assertIn("第 2 行", str(raised.exception))
                self.assertNotIn("test-password", str(raised.exception))
                self.assertNotIn("invalid-secret", str(raised.exception))

    def test_rejects_malformed_target_rows_without_echoing_api_keys(self):
        for row in ("incomplete", self.target(email="invalid"), self.target(api="ftp://mail.example/private-key"),
                    self.target(api="https:///private-key"), self.target(api="https://[invalid/private-key")):
            with self.subTest(row_type=row.count("----")):
                with self.assertRaises(OperationError) as raised:
                    parse_batch_lists(self.account(), "\n\n" + row)
                self.assertIn("第 3 行", str(raised.exception))
                self.assertNotIn("private-key", str(raised.exception))

    def test_rejects_duplicate_accounts_and_destinations_case_insensitively(self):
        examples = (
            (self.account() + "\n" + self.account("OLD@example.com"), self.target() + "\n" + self.target("other@example.com")),
            (self.account() + "\n" + self.account("other@example.com"), self.target() + "\n" + self.target("NEW@example.com")),
        )
        for accounts, targets in examples:
            with self.assertRaisesRegex(OperationError, "重复"):
                parse_batch_lists(accounts, targets)

    def test_rejects_destination_colliding_with_any_original_account(self):
        with self.assertRaisesRegex(OperationError, "相同"):
            parse_batch_lists(self.account(), self.target("OLD@example.com"))
        with self.assertRaisesRegex(OperationError, "原账号邮箱重复"):
            parse_batch_lists(self.account() + "\n" + self.account("other@example.com"),
                              self.target("other@example.com") + "\n" + self.target())


if __name__ == "__main__":
    unittest.main()
