import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(TOOLS))

import case_set


def make_case(root: Path, case_id: str, verdict: str, campaign=None, report: str | None = None,
              findings_extra: dict | None = None) -> Path:
    case = root / "2026" / "11" / "30" / case_id
    (case / "analysis").mkdir(parents=True)
    (case / "report").mkdir()
    (case / "summary.json").write_text(json.dumps({"case_id": case_id}), encoding="utf-8")
    state = {"schema_version": "1.0", "case_id": case_id, "verdict": verdict, "severity": "low",
             "confidence": "low", "finalized": False,
             "stages": {"report": {"status": "completed", "note": "x", "updated_utc": "t"}}}
    findings = {"schema_version": "1.0", "case_id": case_id, "findings": []}
    if campaign is not None:
        findings["campaign"] = campaign
    findings.update(findings_extra or {})
    (case / "analysis" / "state.json").write_text(json.dumps(state), encoding="utf-8")
    (case / "analysis" / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    (case / "report" / "final-report.md").write_text(
        report if report is not None else
        f"# Informe: {case_id}\n\n**Veredicto:** {verdict} | **Severidad:** low | **Confianza:** low | **Campaña:** ninguna\n\n## Resumen\nx\n",
        encoding="utf-8")
    return case


def load(case: Path, name: str):
    return json.loads((case / "analysis" / f"{name}.json").read_text(encoding="utf-8"))


def camp(cid, role="member", primary="CASE-P", **extra):
    block = {"id": cid, "name": "n", "primary_case": primary, "role": role, "basis": "b"}
    block.update(extra)
    return block


class CaseSetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args):
        return case_set.main([*map(str, args)])

    def test_verdict_dry_run_does_not_write_and_apply_updates_all_files(self):
        case = make_case(self.root, "CASE-1-aaaa1111", "inconclusive")
        before = {p: p.read_bytes() for p in case.rglob("*") if p.is_file()}
        base = ["veredicto", "aaaa1111", "--raiz", self.root, "--veredicto", "legitimate",
                "--severidad", "none", "--confianza", "medium", "--motivo", "Revisión manual", "--fecha", "2026-11-30"]
        self.assertEqual(self.run_cli(*base), 0)
        self.assertEqual(before, {p: p.read_bytes() for p in case.rglob("*") if p.is_file()})
        self.assertEqual(self.run_cli(*base, "--aplicar", "--finalizar"), 0)
        state, findings = load(case, "state"), load(case, "findings")
        self.assertEqual((state["verdict"], state["severity"], state["confidence"]), ("legitimate", "none", "medium"))
        self.assertTrue(state["finalized"])
        self.assertEqual(state["analyst_override"]["previous_verdict"], "inconclusive")
        self.assertEqual(findings["analyst_review"]["decision"], "legitimate")
        self.assertIsNone(findings["campaign"]["id"])
        report = (case / "report" / "final-report.md").read_text(encoding="utf-8")
        self.assertIn("**Veredicto:** legitimate | **Severidad:** none | **Confianza:** medium", report)
        self.assertIn("Revisión manual del analista (2026-11-30)", report)
        self.assertEqual(self.run_cli(*base, "--aplicar"), 0)       # idempotente: no duplica la nota
        self.assertEqual(report.count("Revisión manual del analista"),
                         (case / "report" / "final-report.md").read_text(encoding="utf-8").count(
                             "Revisión manual del analista"))

    def test_verdict_to_non_malicious_clears_campaign_keeping_legacy(self):
        case = make_case(self.root, "CASE-1-bbbb2222", "phishing", camp("CMP-202611-05"))
        self.run_cli("veredicto", "bbbb2222", "--raiz", self.root, "--veredicto", "spam", "--motivo", "m", "--aplicar")
        block = load(case, "findings")["campaign"]
        self.assertIsNone(block["id"])
        self.assertEqual(block["role"], "none")
        self.assertEqual(block["legacy_id"], "CMP-202611-05")

    def test_assign_requires_malicious_and_sets_primary_and_members(self):
        a = make_case(self.root, "CASE-1-aaaa1111", "phishing")
        b = make_case(self.root, "CASE-2-bbbb2222", "phishing")
        c = make_case(self.root, "CASE-3-cccc3333", "spam")
        self.assertEqual(self.run_cli("campana-asignar", "aaaa1111", "bbbb2222", "--raiz", self.root,
                                      "--id", "CMP-202611-30", "--nombre", "Nueva", "--aplicar"), 0)
        self.assertEqual(load(a, "findings")["campaign"]["role"], "primary")
        self.assertEqual(load(b, "findings")["campaign"]["role"], "member")
        self.assertEqual(load(b, "findings")["campaign"]["primary_case"], "CASE-1-aaaa1111")
        self.assertEqual(self.run_cli("campana-asignar", "cccc3333", "--raiz", self.root,
                                      "--id", "CMP-202611-30", "--aplicar"), 2)   # spam: rechazado
        self.assertNotIn("id", load(c, "findings").get("campaign", {}) or {})
        self.assertEqual(self.run_cli("campana-asignar", "aaaa1111", "--raiz", self.root,
                                      "--id", "CMP-bad", "--aplicar"), 2)

    def test_clear_campaign(self):
        case = make_case(self.root, "CASE-1-aaaa1111", "spam", camp("CMP-202610-25"))
        self.run_cli("campana-quitar", "aaaa1111", "--raiz", self.root, "--motivo", "retirada", "--aplicar")
        block = load(case, "findings")["campaign"]
        self.assertEqual((block["id"], block["role"], block["legacy_id"]), (None, "none", "CMP-202610-25"))

    def test_renumber_is_single_pass_and_idempotent(self):
        a = make_case(self.root, "CASE-1-aaaa1111", "phishing", camp("CMP-202610-03", "primary", "CASE-1-aaaa1111"),
                      findings_extra={"note": "ver CMP-202610-04 y CMP-202610-03"})
        b = make_case(self.root, "CASE-2-bbbb2222", "phishing", camp("CMP-202610-04", "primary", "CASE-2-bbbb2222"))
        args = ["campana-renumerar", "--raiz", self.root, "--mapa", "CMP-202610-03=CMP-202610-04",
                "--mapa", "CMP-202610-04=CMP-202610-05", "--texto"]
        self.assertEqual(self.run_cli(*args, "--aplicar"), 0)
        fa, fb = load(a, "findings"), load(b, "findings")
        self.assertEqual((fa["campaign"]["id"], fa["campaign"]["legacy_id"]), ("CMP-202610-04", "CMP-202610-03"))
        self.assertEqual((fb["campaign"]["id"], fb["campaign"]["legacy_id"]), ("CMP-202610-05", "CMP-202610-04"))
        self.assertEqual(fa["note"], "ver CMP-202610-05 y CMP-202610-04")        # sin encadenar 03→04→05
        self.assertEqual(self.run_cli(*args, "--aplicar"), 0)                    # segunda vez: no cambia
        self.assertEqual(load(a, "findings")["campaign"]["id"], "CMP-202610-04")

    def test_merge_campaigns_sets_primary_and_legacy(self):
        a = make_case(self.root, "CASE-1-aaaa1111", "phishing", camp("CMP-202610-53", "primary", "CASE-1-aaaa1111"))
        b = make_case(self.root, "CASE-2-bbbb2222", "phishing", camp("CMP-202610-55", "primary", "CASE-2-bbbb2222"))
        self.assertEqual(self.run_cli("campana-fusionar", "--raiz", self.root, "--desde", "CMP-202610-53",
                                      "CMP-202610-55", "--hacia", "CMP-202610-10", "--principal", "bbbb2222",
                                      "--nombre", "Fusionada", "--relacionada", "CMP-202611-01", "--aplicar"), 0)
        fa, fb = load(a, "findings")["campaign"], load(b, "findings")["campaign"]
        self.assertEqual((fa["id"], fa["role"], fa["legacy_id"]), ("CMP-202610-10", "member", "CMP-202610-53"))
        self.assertEqual((fb["id"], fb["role"], fb["primary_case"]), ("CMP-202610-10", "primary", "CASE-2-bbbb2222"))
        self.assertEqual(fb["related"], ["CMP-202611-01"])

    def test_invalid_json_aborts_without_writing(self):
        good = make_case(self.root, "CASE-1-aaaa1111", "spam", camp("CMP-202610-25"))
        bad = make_case(self.root, "CASE-2-bbbb2222", "spam", camp("CMP-202610-25"))
        (bad / "analysis" / "findings.json").write_text('{"campaign": {"id": "x",}', encoding="utf-8")
        before = (good / "analysis" / "findings.json").read_bytes()
        self.assertEqual(self.run_cli("campana-quitar", "aaaa1111", "bbbb2222", "--raiz", self.root, "--aplicar"), 2)
        self.assertEqual(before, (good / "analysis" / "findings.json").read_bytes())

    def test_validate_reports_vocabulary_and_policy_problems(self):
        make_case(self.root, "CASE-1-aaaa1111", "phishing")                              # malicioso sin campaña
        make_case(self.root, "CASE-2-bbbb2222", "spam", camp("CMP-202610-25"))           # spam con campaña
        ok = make_case(self.root, "CASE-3-cccc3333", "phishing", camp("CMP-202611-01", "primary", "CASE-3-cccc3333"))
        state = load(ok, "state")
        state["severity"] = "informational"
        (ok / "analysis" / "state.json").write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(self.run_cli("validar", "--raiz", self.root), 0)
        self.assertEqual(self.run_cli("validar", "--raiz", self.root, "--estricto"), 1)


if __name__ == "__main__":
    unittest.main()
