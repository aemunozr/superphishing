import base64
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(TOOLS))

import campaign_match
import ioc_common
import ioc_export


def make_case(root: Path, case_id: str, verdict: str, *, campaign=None, iocs_block=None, iocs_monitoring=None,
              urls=None, sha=None, sender="x@evil.test", date="2026-11-10 10:00:00-03:00") -> Path:
    case = root / "2026" / "11" / "27" / case_id
    (case / "analysis").mkdir(parents=True)
    (case / "extracted").mkdir()
    (case / "summary.json").write_text(json.dumps(
        {"case_id": case_id, "sender": sender, "subject": "asunto", "date": date}), encoding="utf-8")
    (case / "extracted" / "urls.json").write_text(json.dumps(
        [{"value": f"https://{h}/x", "host": h, "sources": ["html:a.href"]} for h in (urls or [])]), encoding="utf-8")
    (case / "extracted" / "attachments.json").write_text(json.dumps(
        [{"original_name": "a.pdf", "sha256": sha}] if sha else []), encoding="utf-8")
    findings = {"case_id": case_id, "verdict": verdict}
    if campaign:
        findings["campaign"] = {"id": campaign, "role": "member", "primary_case": "CASE-P", "name": "n"}
    if iocs_block is not None:
        findings["iocs_for_blocking"] = iocs_block
    if iocs_monitoring is not None:
        findings["iocs_for_monitoring"] = iocs_monitoring
    (case / "analysis" / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    (case / "analysis" / "state.json").write_text(json.dumps({"verdict": verdict}), encoding="utf-8")
    return case


class IocCommonTests(unittest.TestCase):
    def test_classify_and_shape(self):
        self.assertEqual(ioc_common.classify("https://a.com/x"), "url")
        self.assertEqual(ioc_common.classify("1.2.3.4"), "ip")
        self.assertEqual(ioc_common.classify("a" * 64), "sha256")
        self.assertEqual(ioc_common.classify("evil.example.com"), "domain")
        self.assertIsNone(ioc_common.classify("cloudflare.php"))
        self.assertEqual(ioc_common.host_shape("223.215.109.208.host.secureserver.net"), "#.#.#.#.host.secureserver.net")
        self.assertEqual(ioc_common.host_shape("pdf-0bb4bcb5.eastus2.cloudapp.azure.com"), "pdf-H.eastus2.cloudapp.azure.com")

    def test_parse_section_accepts_the_three_formats(self):
        listed, _ = ioc_common.parse_section([{"type": "domain", "value": "evil.com", "context": "c"},
                                              {"type": "subject", "value": "x"}])
        self.assertEqual([(e["type"], e["value"]) for e in listed], [("domain", "evil.com")])
        dicted, _ = ioc_common.parse_section({"domains": ["a.com"], "urls": ["https://a.com/p"], "note": "n"})
        self.assertEqual({(e["type"], e["value"]) for e in dicted}, {("domain", "a.com"), ("url", "https://a.com/p")})
        texts, skipped = ioc_common.parse_section(["orcressedia.com (opcional, solo tracking)", "texto libre sin ioc"])
        self.assertEqual(texts[0]["value"], "orcressedia.com")
        self.assertEqual(skipped, 1)

    def test_sanitize_url_removes_query_and_victim_email_path(self):
        b64 = base64.b64encode(b"victima@itau.cl").decode()
        url, changed = ioc_common.sanitize_url(f"https://h.host.secureserver.net/{b64}?a=1")
        self.assertEqual(url, "https://h.host.secureserver.net/")
        self.assertTrue(changed)
        self.assertEqual(ioc_common.sanitize_url("https://a.com/p/q")[0], "https://a.com/p/q")


class IocExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self, *extra):
        out = self.root / "o" / "ioc.csv"
        self.assertEqual(ioc_export.main([str(self.root), "--output", str(out), *extra]), 0)
        with out.open(encoding="utf-8-sig", newline="") as fh:
            return list(csv.DictReader(fh))

    def test_dedup_merges_cases_and_campaigns_and_applies_rules(self):
        b64 = base64.b64encode(b"v@itau.cl").decode()
        block = [{"type": "domain", "value": "kondwty.com", "context": "destino"},
                 {"type": "domain", "value": "share.google", "context": "tecnica"},
                 {"type": "url", "value": "https://share.google/abc123", "context": "enlace"},
                 {"type": "url", "value": f"https://1.2.3.4.host.secureserver.net/{b64}", "context": "uri"},
                 {"type": "domain", "value": "pdf-1.eastus2.cloudapp.azure.com", "context": "host"},
                 {"type": "ip", "value": "74.125.1.1", "context": "relay"},
                 {"type": "email", "value": "bad@gmail.com", "context": "solo vigilar"}]
        make_case(self.root, "CASE-1", "phishing", campaign="CMP-202611-01", iocs_block=block, date="2026-11-01 10:00:00")
        make_case(self.root, "CASE-2", "phishing", campaign="CMP-202611-01", iocs_block=block[:1], date="2026-11-05 10:00:00")
        make_case(self.root, "CASE-3", "spam", iocs_block=[{"type": "domain", "value": "spam.com"}])
        rows = {(r["tipo"], r["valor"]): r for r in self.rows()}
        self.assertEqual(rows[("domain", "kondwty.com")]["accion"], "bloquear")
        self.assertEqual(rows[("domain", "kondwty.com")]["casos"], "2")
        self.assertEqual(rows[("domain", "kondwty.com")]["primer_visto"], "2026-11-01")
        self.assertEqual(rows[("domain", "kondwty.com")]["ultimo_visto"], "2026-11-05")
        self.assertEqual(rows[("domain", "share.google")]["accion"], "excluido_compartido")
        self.assertEqual(rows[("url", "https://share.google/abc123")]["accion"], "bloquear")
        self.assertIn(("url", "https://1.2.3.4.host.secureserver.net/"), rows)         # correo de la víctima fuera
        self.assertEqual(rows[("domain", "pdf-1.eastus2.cloudapp.azure.com")]["accion"], "bloquear")
        self.assertEqual(rows[("ip", "74.125.1.1")]["accion"], "monitorear")
        self.assertEqual(rows[("email", "bad@gmail.com")]["accion"], "monitorear")
        self.assertNotIn(("domain", "spam.com"), rows)                                  # spam no se exporta

    def test_txt_lists_only_blockable_values_and_suspicious_is_opt_in(self):
        make_case(self.root, "CASE-1", "phishing", iocs_block=[{"type": "domain", "value": "evil.com"}],
                  iocs_monitoring=[{"type": "domain", "value": "watch.com"}])
        make_case(self.root, "CASE-2", "suspicious", iocs_block=[{"type": "domain", "value": "maybe.com"}])
        out = self.root / "o" / "ioc.txt"
        ioc_export.main([str(self.root), "--formato", "txt", "--output", str(out)])
        text = out.read_text(encoding="utf-8")
        self.assertIn("evil.com", text)
        self.assertNotIn("watch.com", text)
        self.assertNotIn("maybe.com", text)
        ioc_export.main([str(self.root), "--formato", "txt", "--incluir-suspicious", "--output", str(out)])
        self.assertIn("maybe.com", out.read_text(encoding="utf-8"))


class CampaignMatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def suggestions(self, *extra):
        out = self.root / "o" / "m.json"
        self.assertEqual(campaign_match.main([str(self.root), "--formato", "json", "--output", str(out), *extra]), 0)
        return {r["case_id"]: r["suggestions"] for r in json.loads(out.read_text(encoding="utf-8"))}

    def test_matches_by_hash_host_and_pattern_and_reports_new_campaign(self):
        sha = "ab" * 32
        make_case(self.root, "CASE-A", "phishing", campaign="CMP-202611-15", sha=sha,
                  urls=["223.215.109.208.host.secureserver.net"], iocs_block=[
                      {"type": "domain", "value": "kondwty.com"}])
        make_case(self.root, "CASE-B", "phishing", campaign="CMP-202611-01", urls=["other.example.org"])
        make_case(self.root, "CASE-N1", "phishing", sha=sha)                                         # mismo hash
        make_case(self.root, "CASE-N2", "phishing", urls=["122.92.74.97.host.secureserver.net"])     # misma forma
        make_case(self.root, "CASE-N3", "phishing", urls=["kondwty.com"])                            # mismo dominio
        make_case(self.root, "CASE-N4", "phishing", urls=["nada.example.net"])                       # sin relación
        make_case(self.root, "CASE-L", "legitimate", urls=["kondwty.com"])                           # no es candidato
        result = self.suggestions()
        self.assertNotIn("CASE-L", result)
        self.assertEqual(result["CASE-N1"][0]["campaign"], "CMP-202611-15")
        self.assertEqual(result["CASE-N1"][0]["confidence"], "alta")
        self.assertEqual(result["CASE-N2"][0]["campaign"], "CMP-202611-15")
        self.assertIn("patrón", result["CASE-N2"][0]["evidence"][0])
        self.assertEqual(result["CASE-N3"][0]["campaign"], "CMP-202611-15")
        self.assertEqual(result["CASE-N4"], [])

    def test_common_infrastructure_is_ignored(self):
        for n in range(12):                         # dominio presente en muchos casos: infraestructura común
            make_case(self.root, f"CASE-C{n}", "legitimate", urls=["muycomun.com"])
        make_case(self.root, "CASE-A", "phishing", campaign="CMP-202611-01", urls=["muycomun.com"])
        make_case(self.root, "CASE-N", "phishing", urls=["muycomun.com"])
        self.assertEqual(self.suggestions()["CASE-N"], [])


if __name__ == "__main__":
    unittest.main()
