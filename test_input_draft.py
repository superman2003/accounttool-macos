import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from input_draft import DraftError, load_draft, save_draft


class InputDraftTests(unittest.TestCase):
    def test_draft_round_trip_replaces_ciphertext(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "input_draft.dat"
        self.assertEqual(load_draft(path), {})
        first = {"fields": {"password": "draft-fixture-password"}, "accounts": "old@example.test"}
        save_draft(path, first)
        self.assertNotIn(b"draft-fixture-password", path.read_bytes())
        self.assertEqual(load_draft(path), first)
        second = {"fields": {"email": "name@example.test"}, "accounts": "another@example.test"}
        save_draft(path, second)
        self.assertEqual(load_draft(path), second)
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_damaged_draft_is_reported(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "input_draft.dat"
        path.write_bytes(b"not a valid draft!")
        with self.assertRaises(DraftError):
            load_draft(path)
