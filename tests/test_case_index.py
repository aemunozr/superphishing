import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(TOOLS))

import case_index


def make_case(root: Path, case_id: str, sender: str, subject: str, hosts: list[str], risk: str = "none",
              auth: str = "spf=pass dkim=none dmarc=fail") -> Path:
    case = root / "2026" / "10" / "25" / case_id
    (case / "extracted").mkdir(parents=True)
    (case / "summary.json").write_text(json.dumps({
        "case_id": case_id, "date": "2026-10-07 19:44:30-03:00", "sender": sender, "subject": subject,
        "key_headers": {"Authentication-Results": [auth]}, "static_scan": {"overall_risk": risk}}), encoding="utf-8")
    (case / "extracted" / "urls.json").write_text(json.dumps(
        [{"value": f"https://{h}/x", "host": h, "sources": ["html:a.href"]} for h in hosts]
        + [{"value": "https://img.example.org/l.png", "host": "img.example.org", "sources": ["html:img.src"]}]),
        encoding="utf-8")
    (case / "extracted" / "attachments.json").write_text(json.dumps(
        [{"original_name": "a.pdf", "sha256": "abcdef1234567890"}]), encoding="utf-8")
    return case


class CaseIndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_registrable_and_subject_normalization(self):
        self.assertEqual(case_index.registrable("a.b.example.com"), "example.com")
        self.assertEqual(case_index.registrable("x.empresa.co.uk"), "empresa.co.uk")
        self.assertEqual(case_index.registrable("82.47.63.244"), "82.47.63.244")
        self.assertEqual(case_index.normalize_subject("RE: Factura 12345 pendiente"), "factura # pendiente")

    def test_entry_fields_and_image_hosts_excluded(self):
        make_case(self.root, "CASE-1", "Ana <ana@mala.com>", "Factura 1", ["land.evil.net"], "high")
        entry = case_index.load_entry(next(self.root.rglob("CASE-1")))
        self.assertEqual(entry["sender_domain"], "mala.com")
        self.assertEqual(entry["link_domains"], ["evil.net"])
        self.assertEqual(entry["auth"], "spf=pass dkim=none dmarc=fail")
        self.assertEqual(entry["attachments"], ["a.pdf#abcdef12"])
        self.assertEqual(entry["verdict"], "pending")
        self.assertFalse(entry["analyzed"])
        (next(self.root.rglob("CASE-1")) / "analysis").mkdir()
        (next(self.root.rglob("CASE-1")) / "analysis" / "state.json").write_text(
            json.dumps({"verdict": "pending"}), encoding="utf-8")
        self.assertFalse(case_index.load_entry(next(self.root.rglob("CASE-1")))["analyzed"])
        (next(self.root.rglob("CASE-1")) / "analysis" / "state.json").write_text(
            json.dumps({"verdict": "spam"}), encoding="utf-8")
        self.assertTrue(case_index.load_entry(next(self.root.rglob("CASE-1")))["analyzed"])

    def test_groups_by_shared_host_then_by_sender_subject(self):
        make_case(self.root, "CASE-1", "a@x.com", "Hola 1", ["k.evil.net"], "high")
        make_case(self.root, "CASE-2", "b@y.com", "Otro 2", ["z.evil.net"], "none")
        make_case(self.root, "CASE-3", "c@z.com", "Boletín 7", ["news.ok.org"])
        make_case(self.root, "CASE-4", "c@z.com", "Boletín 8", ["news2.other.org"])
        entries = [case_index.load_entry(d) for d in case_index.find_case_dirs(self.root)]
        case_index.assign_groups(entries, "auto")
        groups = {e["case_id"]: e["group"] for e in entries}
        self.assertEqual(groups["CASE-1"], "H:evil.net")
        self.assertEqual(groups["CASE-2"], "H:evil.net")
        self.assertEqual(groups["CASE-3"], groups["CASE-4"])
        self.assertTrue(groups["CASE-3"].startswith("S:z.com|"))
        ordered = case_index.group_entries(entries)
        self.assertEqual(ordered[0][0], "H:evil.net")      # el de mayor riesgo va primero

    def test_common_domains_are_ignored_as_key(self):
        for n in range(12):
            make_case(self.root, f"CASE-{n:02d}", f"u{n}@s{n}.com", f"Asunto distinto {n}x", ["www.ms.com"])
        entries = [case_index.load_entry(d) for d in case_index.find_case_dirs(self.root)]
        common = case_index.assign_groups(entries, "auto")
        self.assertEqual(common, {"ms.com"})       # 12 casos > límite mínimo de 10
        self.assertTrue(all(e["group"].startswith("S:") for e in entries))

    def test_cli_is_read_only(self):
        make_case(self.root, "CASE-1", "a@x.com", "Hola", ["k.evil.net"])
        before = {p: p.read_bytes() for p in self.root.rglob("*.json")}
        out = self.root / "out" / "i.txt"
        self.assertEqual(case_index.main([str(self.root), "--solo-grupos", "--output", str(out)]), 0)
        self.assertIn("Casos: 1 | Grupos: 1", out.read_text(encoding="utf-8"))
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*.json") if "out" not in p.parts})


if __name__ == "__main__":
    unittest.main()
