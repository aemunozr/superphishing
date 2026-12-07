"""Mejoras de proceso: bloqueo de ingesta, cierre de etapas, validación ampliada, URLs de correos
adjuntos y caso principal de campañas fuera de la ruta. Datos sintéticos, sin red."""
import base64
import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import case_report
import case_set
import graph_import
import ingest_lock
import ingest_msg
from common import is_mime_message, mime_message_parts, sha256_bytes
from static_scan import scan_bytes
from test_ioc_tools import make_case as make_ioc_case

PHISH_URL = "https://qj5z69uwfz6bwx7w717c.example/g4fcyucv4g/cloudflare.php?id=1"
HTML_PAGE = ('<html><body><p>Documento</p><a href="%s">DESCARGAR DOCUMENTO AQUI</a></body></html>' % PHISH_URL)


def mht_message(html: str, extra_parts: str = "") -> bytes:
    """Correo adjunto con la página en base64, como el caso PRESUPUESTO APROBADO."""
    encoded = base64.encodebytes(html.encode("utf-8")).decode("ascii")
    return ("From: x@example.test\r\nSubject: doc\r\nMIME-Version: 1.0\r\n"
            "Content-Type: multipart/related; boundary=\"B\"\r\n\r\n"
            "--B\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            f"{encoded}\r\n{extra_parts}--B--\r\n").encode("ascii")


class IngestLockTests(unittest.TestCase):
    def test_second_holder_is_rejected_until_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "storage" / "cases.db"
            with ingest_lock.ingest_lock(db, "primera"):
                with self.assertRaises(ingest_lock.IngestLocked) as ctx:
                    with ingest_lock.ingest_lock(db, "segunda"):
                        pass
                self.assertIn("primera", str(ctx.exception))
                self.assertEqual(graph_import.run_locked(db, "tercera", lambda: 0), ingest_lock.LOCKED_EXIT_CODE)
            # Liberado: una nueva pasada entra y devuelve su propio código.
            self.assertEqual(graph_import.run_locked(db, "cuarta", lambda: 7), 7)

    def test_summary_goes_to_file_and_console_gets_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "logs" / "r.json"
            with patch("builtins.print") as printed:
                graph_import.emit_summary({"counts": {"imported": 2}, "results": []}, out)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["counts"], {"imported": 2})
            self.assertIn("imported=2", printed.call_args[0][0])

    def test_publish_retries_permission_error(self):
        calls = {"n": 0}

        class Flaky:
            def replace(self, target):
                calls["n"] += 1
                if calls["n"] < 3:
                    raise PermissionError("[WinError 5] Acceso denegado")

        ingest_msg.publish_case_dir(Flaky(), Path("x"), sleep=lambda s: None)
        self.assertEqual(calls["n"], 3)

        class Always:
            def replace(self, target):
                raise PermissionError("bloqueado")

        with self.assertRaises(PermissionError):
            ingest_msg.publish_case_dir(Always(), Path("x"), sleep=lambda s: None)


def make_set_case(root: Path, case_id: str, verdict: str, stages: dict, *, finalized=True, report=True,
                  findings=None, campaign=None) -> Path:
    case = root / "2026" / "12" / "07" / case_id
    (case / "analysis").mkdir(parents=True)
    (case / "report").mkdir()
    (case / "summary.json").write_text(json.dumps({"case_id": case_id}), encoding="utf-8")
    state = {"schema_version": "1.0", "case_id": case_id, "verdict": verdict, "severity": "low",
             "confidence": "high", "finalized": finalized, "updated_utc": "2026-12-07T12:40:00+00:00",
             "stages": stages}
    body = {"schema_version": "1.0", "case_id": case_id, "verdict": verdict, "findings": findings or []}
    if campaign is not None:
        body["campaign"] = campaign
    (case / "analysis" / "state.json").write_text(json.dumps(state), encoding="utf-8")
    (case / "analysis" / "findings.json").write_text(json.dumps(body), encoding="utf-8")
    if report:
        (case / "report" / "final-report.md").write_text("# Informe\n", encoding="utf-8")
    return case


def pending(note="Pendiente de evaluación del agente."):
    return {"status": "pending", "note": note, "updated_utc": "2026-12-07T12:34:57+00:00",
            "started_utc": None, "completed_utc": None}


def done(completed="2026-12-07T12:34:57+00:00"):
    return {"status": "completed", "note": "ok", "updated_utc": "2026-12-07T12:34:57+00:00",
            "started_utc": completed, "completed_utc": completed}


GOOD_FINDING = {"id": "F1", "title": "t", "observation": "o", "interpretation": "i",
                "created_utc": "2026-12-07T12:40:00+00:00"}


class CloseStagesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def state(self, case):
        return json.loads((case / "analysis" / "state.json").read_text(encoding="utf-8"))

    def test_close_uses_real_time_and_keeps_dry_run(self):
        case = make_set_case(self.root, "CASE-20261207-123457-8f28bd2d", "spam",
                             {"ingestion": done(), "triage": pending(), "ioc_analysis": pending(),
                              "report": pending(), "dynamic_analysis": {"status": "not_applicable"}},
                             finalized=False, findings=[{"id": "F1", "title": "t", "observation": "o",
                                                         "interpretation": "i"}])
        before = (case / "analysis" / "state.json").read_bytes()
        self.assertEqual(case_set.main(["cerrar", "8f28bd2d", "--raiz", str(self.root)]), 0)
        self.assertEqual(before, (case / "analysis" / "state.json").read_bytes())

        start = datetime.now().astimezone()
        self.assertEqual(case_set.main(["cerrar", "8f28bd2d", "--raiz", str(self.root), "--aplicar"]), 0)
        state = self.state(case)
        stages = state["stages"]
        self.assertEqual(stages["triage"]["status"], "completed")
        self.assertEqual(stages["report"]["status"], "completed")
        self.assertEqual(stages["ioc_analysis"]["status"], "skipped")
        self.assertEqual(stages["dynamic_analysis"]["status"], "not_applicable")
        stamp = datetime.fromisoformat(stages["triage"]["completed_utc"])
        self.assertGreaterEqual(stamp.timestamp(), start.timestamp() - 2)          # hora real, no inventada
        self.assertIsNone(stages["ioc_analysis"]["completed_utc"])
        self.assertTrue(state["finalized"])
        self.assertEqual(state["finalized_utc"], "2026-12-07T12:40:00+00:00")    # última escritura del agente
        self.assertNotIn("Pendiente", stages["triage"]["note"])                    # nota por defecto sustituida
        findings = json.loads((case / "analysis" / "findings.json").read_text(encoding="utf-8"))
        self.assertEqual(findings["findings"][0]["created_utc"], "2026-12-07T12:40:00+00:00")
        # Idempotente: una segunda pasada no cambia nada.
        snapshot = (case / "analysis" / "state.json").read_bytes()
        self.assertEqual(case_set.main(["cerrar", "8f28bd2d", "--raiz", str(self.root), "--aplicar"]), 0)
        self.assertEqual(snapshot, (case / "analysis" / "state.json").read_bytes())

    def test_completar_and_agent_notes_are_kept(self):
        case = make_set_case(self.root, "CASE-1-aaaa1111", "phishing",
                             {"url_analysis": pending("Probe REMnux hecho"), "report": done()})
        case_set.main(["cerrar", "aaaa1111", "--raiz", str(self.root), "--completar", "url_analysis", "--aplicar"])
        stage = self.state(case)["stages"]["url_analysis"]
        self.assertEqual(stage["status"], "completed")
        self.assertTrue(stage["note"].startswith("Probe REMnux hecho | Cerrada por case_set.py cerrar"))

    def test_missing_completed_utc_is_filled_from_last_update(self):
        stage = done()
        stage["completed_utc"] = None
        case = make_set_case(self.root, "CASE-1-aaaa1111", "spam", {"report": stage})
        case_set.main(["cerrar", "aaaa1111", "--raiz", str(self.root), "--aplicar"])
        self.assertEqual(self.state(case)["stages"]["report"]["completed_utc"], "2026-12-07T12:34:57+00:00")

    def test_pending_verdict_is_error_when_explicit_and_skipped_in_bulk(self):
        case = make_set_case(self.root, "CASE-1-aaaa1111", "pending", {"triage": pending()}, finalized=False)
        self.assertEqual(case_set.main(["cerrar", "aaaa1111", "--raiz", str(self.root), "--aplicar"]), 2)
        self.assertEqual(case_set.main(["cerrar", "--raiz", str(self.root), "--aplicar"]), 0)
        self.assertEqual(self.state(case)["stages"]["triage"]["status"], "pending")

    def test_report_stage_needs_report_file(self):
        make_set_case(self.root, "CASE-1-aaaa1111", "spam", {"report": pending()}, report=False)
        self.assertEqual(case_set.main(["cerrar", "aaaa1111", "--raiz", str(self.root), "--aplicar"]), 2)


class ValidateExtendedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def issues(self, case):
        return case_set.validate_case(case_set.CaseFiles(case))

    def test_open_stages_undated_completed_and_finding_schema(self):
        undated = done()
        undated["completed_utc"] = None
        case = make_set_case(self.root, "CASE-1-aaaa1111", "spam",
                             {"triage": pending(), "report": undated},
                             findings=[{"id": "F1", "title": "Read AI", "detail": "x"}],
                             campaign={"id": None, "role": "none"})
        text = " | ".join(self.issues(case))
        self.assertIn("caso finalizado con etapas abiertas: triage", text)
        self.assertIn("etapas completed sin completed_utc: report", text)
        self.assertIn("observation x1", text)
        self.assertIn("created_utc x1", text)

    def test_clean_case_has_no_issues(self):
        case = make_set_case(self.root, "CASE-1-aaaa1111", "spam", {"report": done()}, findings=[GOOD_FINDING],
                             campaign={"id": None, "role": "none"})
        self.assertEqual(self.issues(case), [])

    def test_malicious_without_campaign_gets_strong_suggestion_from_ref(self):
        sha = "cd" * 32
        ref = self.root / "ref"
        make_ioc_case(ref, "CASE-P", "phishing", campaign="CMP-202611-05", sha=sha, urls=["evil-host.example"])
        make_ioc_case(ref, "CASE-Q", "phishing", campaign="CMP-202611-05", sha=sha, urls=["evil-host.example"])
        target = self.root / "dic"
        make_ioc_case(target, "CASE-N", "phishing", sha=sha, urls=["evil-host.example"])
        out = []
        with patch("builtins.print", side_effect=lambda *a, **k: out.append(" ".join(map(str, a)))):
            case_set.main(["validar", "--raiz", str(target), "--ref", str(ref)])
        lines = [x for x in out if x.startswith("CASE-N:") and "campa" in x]
        self.assertEqual(len(lines), 1, out)
        self.assertIn("campaign_match sugiere CMP-202611-05", lines[0])


class EmbeddedMessageTests(unittest.TestCase):
    def test_detection_by_extension_and_headers(self):
        data = mht_message(HTML_PAGE)
        self.assertTrue(is_mime_message(data, "PRESUPUESTO APROBADO_REF.mht.eml"))
        self.assertTrue(is_mime_message(data, "sin_extension"))
        self.assertFalse(is_mime_message(b"%PDF-1.7\nFrom: x", "a.pdf"))
        self.assertFalse(is_mime_message(b"Hola, texto plano\nFrom: alguien", "nota.txt"))

    def test_parts_are_decoded(self):
        parts = mime_message_parts(mht_message(HTML_PAGE))
        self.assertEqual(len(parts["html"]), 1)
        self.assertIn(PHISH_URL, parts["html"][0])

    def test_ingest_extracts_urls_from_attached_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            data = mht_message(HTML_PAGE)
            (folder / "001_doc.mht.eml").write_bytes(data)
            row = {"stored_name": "001_doc.mht.eml", "original_name": "doc.mht.eml", "status": "extracted",
                   "sha256": sha256_bytes(data)}
            rows = ingest_msg.attachment_message_urls(folder, row)
            values = {r["normalized_for_parsing"] for r in rows}
            self.assertIn(PHISH_URL, values)
            self.assertTrue(any(s.startswith("attachment:doc.mht.eml:html") for r in rows for s in r["sources"]))
            self.assertEqual(row["embedded_message"]["urls"], 1)
            # Copia alterada en disco (AV/EDR): no se usa.
            altered = dict(row, sha256="00" * 32)
            self.assertEqual(ingest_msg.attachment_message_urls(folder, altered), [])

    def test_static_scan_supports_message_and_escalates_active_content(self):
        result = scan_bytes(mht_message(HTML_PAGE), "unknown", "doc.mht.eml")
        self.assertEqual((result["status"], result["format"], result["risk"]), ("scanned", "mime_message", "review"))
        self.assertIn(PHISH_URL, result["uris"])
        form = scan_bytes(mht_message('<form action="https://x.example/p"><input type="password"></form>'),
                          "unknown", "x.eml")
        self.assertEqual(form["risk"], "high")
        exe = ("--B\r\nContent-Type: application/octet-stream\r\n"
               "Content-Disposition: attachment; filename=\"factura.exe\"\r\n"
               "Content-Transfer-Encoding: base64\r\n\r\nTVqQAA==\r\n")
        nested = scan_bytes(mht_message("<p>hola</p>", exe), "unknown", "x.eml")
        self.assertEqual(nested["risk"], "high")
        self.assertEqual(nested["active_attachments"], ["factura.exe"])


class CampaignPrimaryTests(unittest.TestCase):
    def write(self, root, month, case_id, block, verdict="phishing"):
        case = root / "2026" / month / "01" / case_id
        (case / "analysis").mkdir(parents=True)
        (case / "summary.json").write_text(json.dumps({"case_id": case_id, "date": "2026-12-01 10:00:00-03:00"}),
                                           encoding="utf-8")
        (case / "analysis" / "state.json").write_text(json.dumps({"verdict": verdict}), encoding="utf-8")
        (case / "analysis" / "findings.json").write_text(json.dumps({"campaign": block}), encoding="utf-8")

    def test_primary_from_members_and_name_from_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "11", "CASE-P", {"id": "CMP-202611-26", "name": "Falsa Dirección del Trabajo",
                                              "role": "primary", "primary_case": "CASE-P"})
            self.write(root, "12", "CASE-M", {"id": "CMP-202611-26", "name": None, "role": "member",
                                              "primary_case": "CASE-P"})
            december = root / "2026" / "12"
            rows = case_report.collect(december)
            plain = {c["id"]: c for c in case_report.count_campaigns(rows)}
            self.assertEqual(plain["CMP-202611-26"]["primary"], "CASE-P")          # declarado por el miembro
            self.assertEqual(plain["CMP-202611-26"]["name"], "")
            ref = case_report.campaign_reference([root])
            full = {c["id"]: c for c in case_report.count_campaigns(rows, ref)}
            self.assertEqual(full["CMP-202611-26"]["name"], "Falsa Dirección del Trabajo")
            out = root / "r.md"
            self.assertEqual(case_report.main([str(december), "--ref", str(root), "--output", str(out)]), 0)
            self.assertIn("| CMP-202611-26 | Falsa Dirección del Trabajo | CASE-P | 1 |",
                          out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
