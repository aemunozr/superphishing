import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(TOOLS))
import case_store


class RelinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "cases.db"

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, case_id: str, path: Path, sha: str) -> None:
        case_store.create_case(self.db, {"case_id": case_id, "case_path": str(path), "source_sha256": sha})

    def test_moved_case_is_relinked_and_intact_case_untouched(self):
        old = self.root / "cases-octubre" / "2026" / "11" / "25" / "CASE-A"
        new = self.root / "cases" / "2026" / "10" / "25" / "CASE-A"
        stays = self.root / "cases" / "2026" / "11" / "20" / "CASE-B"
        new.mkdir(parents=True)
        stays.mkdir(parents=True)
        self.add("CASE-A", old, "a" * 64)
        self.add("CASE-B", stays, "b" * 64)

        dry = case_store.relink_moved_cases(self.db, self.root / "cases")
        self.assertEqual(dry["relinked"], 1)
        self.assertEqual(case_store.get_case_info(self.db, "CASE-A")["case_path"], str(old))   # sin cambios

        applied = case_store.relink_moved_cases(self.db, self.root / "cases", apply=True)
        self.assertEqual(applied["changes"][0]["to"], str(new.resolve()))
        self.assertEqual(case_store.get_case_info(self.db, "CASE-A")["case_path"], str(new.resolve()))
        self.assertEqual(case_store.get_case_info(self.db, "CASE-B")["case_path"], str(stays))
        self.assertEqual(case_store.find_missing_cases(self.db), [])

    def test_ambiguous_and_not_found_are_reported_not_changed(self):
        (self.root / "cases" / "x" / "CASE-A").mkdir(parents=True)
        (self.root / "cases" / "y" / "CASE-A").mkdir(parents=True)
        self.add("CASE-A", self.root / "gone" / "CASE-A", "a" * 64)
        self.add("CASE-Z", self.root / "gone" / "CASE-Z", "c" * 64)
        result = case_store.relink_moved_cases(self.db, self.root / "cases", apply=True)
        self.assertEqual((result["relinked"], result["ambiguous"], result["not_found"]), (0, 1, 1))
        self.assertEqual(case_store.get_case_info(self.db, "CASE-A")["case_path"], str(self.root / "gone" / "CASE-A"))


if __name__ == "__main__":
    unittest.main()
