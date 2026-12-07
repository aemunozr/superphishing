#!/usr/bin/env python3
"""Edición segura de veredicto y campaña de expedientes ya analizados.

Sustituye las ediciones manuales de state.json, findings.json y final-report.md. Por defecto solo
muestra el plan (dry-run); con --aplicar escribe de forma atómica, y solo después de haber calculado y
validado todos los cambios (si un expediente falla, no se escribe ninguno).

Subcomandos:
  veredicto   Cambia veredicto/severidad/confianza por revisión del analista (deja analyst_override en
              state.json, analyst_review en findings.json y una nota en el informe). Si el nuevo veredicto no es
              phishing/malware/fraud, retira la campaña (queda legacy_id).
  campana-asignar   Asigna un caso malicioso a una campaña (existente o nueva).
  campana-quitar    Retira la campaña (id null, role none, legacy_id con el ID anterior).
  campana-renumerar Cambia IDs de campaña según un mapa VIEJO=NUEVO (en una sola pasada, sin encadenar).
  campana-fusionar  Fusiona varias campañas en una.
  cerrar      Cierra las etapas que siguen en pending/running en casos que ya tienen veredicto, con la hora
              real del sistema (triage y report como completed; el resto como skipped salvo --completar).
              Rellena completed_utc/created_utc ausentes con la última actualización registrada.
  validar     Revisa vocabulario, coherencia state/findings, bloque campaign, etapas abiertas en casos
              finalizados, completed_utc y campos de los hallazgos. A los casos maliciosos sin campaña les
              añade la sugerencia fuerte de campaign_match.py (--ref para buscar campañas fuera de --raiz).

Ejemplos:
  case_set.py veredicto CASE-20261120-130356-6b4072fa --veredicto legitimate --severidad none --confianza medium --motivo "Revisión manual" --aplicar
  case_set.py campana-asignar 66aa59ef --id CMP-202611-27 --nombre "Falso DocuSign" --aplicar
  case_set.py campana-renumerar --raiz cases\\2026\\10 --mapa CMP-202610-03=CMP-202610-01 --mapa CMP-202610-04=CMP-202610-02 --texto
  case_set.py campana-fusionar --raiz cases\\2026\\10 --desde CMP-202610-53 CMP-202610-55 --hacia CMP-202610-10 --principal CASE-20261125-183347-b0baa212 --nombre "Falso aviso legal"
  case_set.py cerrar --raiz cases\\2026\\12 --aplicar
  case_set.py cerrar 8f28bd2d --completar ioc_analysis --aplicar
  case_set.py validar --raiz cases\\2026\\12 --ref cases\\2026 --estricto
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from case_report import find_case_dirs  # noqa: E402

VERDICTS = ("phishing", "malware", "fraud", "suspicious", "spam", "legitimate", "inconclusive")
STATE_VERDICTS = VERDICTS + ("pending",)
SEVERITIES = ("critical", "high", "medium", "low", "none", "unknown")
CONFIDENCES = ("high", "medium", "low", "unknown")
STAGE_STATUSES = ("pending", "running", "completed", "skipped", "not_applicable", "failed")
MALICIOUS = ("phishing", "malware", "fraud")
ROLES = ("primary", "member", "none")
OPEN_STAGES = ("pending", "running")
# Etapas que un caso con veredicto e informe ya cumplió por definición.
CLOSE_AS_COMPLETED = ("triage", "report")
# Campos mínimos de cada hallazgo (Skill evidence-reporting).
REQUIRED_FINDING_FIELDS = ("id", "title", "observation", "interpretation", "created_utc")
# Puntaje de campaign_match.py a partir del cual la sugerencia es "alta".
STRONG_MATCH_POINTS = 10
CAMPAIGN_ID = re.compile(r"^CMP-\d{6}-\d{2,3}$")
CAMPAIGN_TOKEN = re.compile(r"(?<![\w-])CMP-\d{6}-\d{2,3}(?!\d)")
SKIP_TEXT_KEYS = ("legacy_id", "id")


class CaseSetError(Exception):
    pass


def now_utc() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def dump(data) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        for attempt in range(4):  # el antivirus puede bloquear el reemplazo un instante
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.5 * (attempt + 1))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class CaseFiles:
    """Archivos editables de un expediente, con detección de cambios al confirmar."""

    def __init__(self, case_dir: Path):
        self.dir = case_dir
        self.id = case_dir.name
        self.paths = {"state": case_dir / "analysis" / "state.json",
                      "findings": case_dir / "analysis" / "findings.json",
                      "report": case_dir / "report" / "final-report.md"}
        self._json: dict[str, object] = {}
        self._orig: dict[str, object] = {}
        self._text: dict[str, str] = {}
        self._text_orig: dict[str, str] = {}

    def json(self, key: str, default=None):
        if key not in self._json:
            path = self.paths[key]
            if path.is_file():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise CaseSetError(f"{self.id}: {path.name} ilegible o con JSON inválido ({exc})")
                if not isinstance(data, dict):
                    raise CaseSetError(f"{self.id}: {path.name} no es un objeto JSON")
                self._orig[key] = copy.deepcopy(data)
            elif default is not None:
                data = copy.deepcopy(default)
                self._orig[key] = None
            else:
                return None
            self._json[key] = data
        return self._json[key]

    def report(self):
        if "report" not in self._text:
            path = self.paths["report"]
            if not path.is_file():
                return None
            self._text["report"] = path.read_text(encoding="utf-8")
            self._text_orig["report"] = self._text["report"]
        return self._text["report"]

    def set_report(self, text: str) -> None:
        self.report()
        self._text["report"] = text

    def changed(self) -> list[str]:
        out = [k for k, v in self._json.items() if v != self._orig.get(k)]
        out += [k for k, v in self._text.items() if v != self._text_orig.get(k)]
        return out

    def commit(self) -> None:
        for key in self.changed():
            if key in self._json:
                write_atomic(self.paths[key], dump(self._json[key]))
            else:
                write_atomic(self.paths[key], self._text[key])


def resolve_cases(root: Path, wanted: list[str]) -> list[Path]:
    dirs = find_case_dirs(root)
    found = []
    for item in wanted:
        hits = [d for d in dirs if d.name == item or d.name.endswith("-" + item) or d.name.endswith(item)]
        if len(hits) != 1:
            raise CaseSetError(f"{item}: {'no existe' if not hits else 'es ambiguo'} bajo {root}")
        found.append(hits[0])
    return found


def skeleton(case_id: str) -> dict:
    return {"schema_version": "1.0", "case_id": case_id, "findings": []}


def campaign_of(findings: dict) -> dict | None:
    value = findings.get("campaign") if findings else None
    return value if isinstance(value, dict) else None


def null_campaign(old, basis: str) -> dict:
    legacy = None
    if isinstance(old, dict):
        legacy = old.get("legacy_id") or old.get("id")
    elif isinstance(old, str) and old:
        legacy = old
    block = {"id": None, "name": None, "primary_case": None, "role": "none", "basis": basis}
    if legacy:
        block["legacy_id"] = legacy
    return block


def clear_state_campaign(state: dict) -> None:
    block = state.get("campaign")
    if isinstance(block, dict) and block.get("id"):
        block["id"] = None
        block["role"] = "none"


def verdict_of(cf: CaseFiles) -> str:
    state = cf.json("state") or {}
    findings = cf.json("findings") or {}
    return str(state.get("verdict") or findings.get("verdict") or "").lower()


# ----- operaciones -----

def op_verdict(cf: CaseFiles, a) -> list[str]:
    notes = []
    state = cf.json("state")
    if state is None:
        raise CaseSetError(f"{cf.id}: no tiene analysis/state.json")
    findings = cf.json("findings", default=skeleton(cf.id))
    prev = {k: state.get(k) for k in ("verdict", "severity", "confidence")}
    severity = a.severidad or state.get("severity") or "unknown"
    confidence = a.confianza or state.get("confidence") or "unknown"
    date = a.fecha or today()
    ts = now_utc()
    override = {"previous_verdict": prev["verdict"], "previous_severity": prev["severity"],
                "previous_confidence": prev["confidence"], "reason": a.motivo, "date": date}
    old = state.get("analyst_override")
    if isinstance(old, dict):
        override["history"] = (old.get("history") or []) + [{k: v for k, v in old.items() if k != "history"}]
    state.update({"verdict": a.veredicto, "severity": severity, "confidence": confidence,
                  "analyst_override": override, "updated_utc": ts})
    if a.finalizar:
        state["finalized"] = True
    report_stage = (state.get("stages") or {}).get("report")
    if isinstance(report_stage, dict):
        report_stage["note"] = (f"Veredicto cambiado de {prev['verdict']} a {a.veredicto} por revisión manual "
                                f"del analista ({date}). Ver informe.")
        report_stage["updated_utc"] = ts
    findings.update({"verdict": a.veredicto, "severity": severity, "confidence": confidence})
    review = {"date": date, "reviewer": "analista", "previous_verdict": prev["verdict"],
              "previous_severity": prev["severity"], "previous_confidence": prev["confidence"],
              "decision": a.veredicto, "reason": a.motivo}
    old_review = findings.get("analyst_review")
    if isinstance(old_review, dict):
        review["history"] = (old_review.get("history") or []) + [{k: v for k, v in old_review.items() if k != "history"}]
    findings["analyst_review"] = review
    notes.append(f"veredicto {prev['verdict']}/{prev['severity']}/{prev['confidence']} -> "
                 f"{a.veredicto}/{severity}/{confidence}")
    camp = campaign_of(findings)
    if a.veredicto not in MALICIOUS:
        if camp and camp.get("id"):
            findings["campaign"] = null_campaign(
                camp, f"Veredicto {a.veredicto} por revisión del analista ({date}); la política no asigna campaña.")
            clear_state_campaign(state)
            notes.append(f"campaña {camp.get('id')} retirada")
        elif camp is None:
            findings["campaign"] = null_campaign(
                findings.get("campaign"), f"Veredicto {a.veredicto} por revisión del analista ({date}); no aplica campaña.")
    elif not (camp and camp.get("id")):
        notes.append("AVISO: veredicto malicioso sin campaña; use campana-asignar")
    text = cf.report()
    if text is not None:
        for label, value in (("Veredicto", a.veredicto), ("Severidad", severity), ("Confianza", confidence)):
            text = re.sub(r"(\*\*%s:\*\*\s*)([A-Za-z_]+)" % label, lambda m: m.group(1) + value, text, count=1)
        marker = f"> **Revisión manual del analista ({date}):**"
        if marker not in text:
            block = (f"{marker} el veredicto pasó de `{prev['verdict']}` ({prev['severity']}/{prev['confidence']}) "
                     f"a `{a.veredicto}` por decisión del analista. Motivo: {a.motivo}")
            lines = text.split("\n")
            idx = next((i for i, ln in enumerate(lines) if "**Veredicto:**" in ln), 0)
            lines[idx + 1:idx + 1] = ["", block]
            text = "\n".join(lines)
        cf.set_report(text)
    return notes


def op_clear(cf: CaseFiles, a) -> list[str]:
    findings = cf.json("findings", default=skeleton(cf.id))
    camp = campaign_of(findings)
    old = camp if camp is not None else findings.get("campaign")
    if camp is not None and not camp.get("id"):
        return []
    findings["campaign"] = null_campaign(old, a.motivo)
    state = cf.json("state")
    if state is not None:
        clear_state_campaign(state)
    text = cf.report()
    if text is not None:
        text = re.sub(r"(\*\*Campaña:\*\*\s*)[^|\n]+", lambda m: m.group(1) + "ninguna ", text, count=1)
        cf.set_report(text)
    return [f"campaña {camp.get('id') if camp else old} retirada"]


def op_assign(cf: CaseFiles, a) -> list[str]:
    findings = cf.json("findings", default=skeleton(cf.id))
    verdict = verdict_of(cf)
    if verdict not in MALICIOUS and not a.forzar:
        raise CaseSetError(f"{cf.id}: veredicto {verdict or 'desconocido'}; solo phishing/malware/fraud llevan campaña "
                           f"(use --forzar para ignorarlo)")
    if not CAMPAIGN_ID.match(a.id):
        raise CaseSetError(f"ID de campaña inválido: {a.id} (formato CMP-AAAAMM-NN)")
    principal_id = a.principal_dirs[0].name
    role = a.rol or ("primary" if cf.id == principal_id else "member")
    old = campaign_of(findings) or {}
    block = {"id": a.id, "name": a.nombre or old.get("name"), "primary_case": principal_id, "role": role,
             "basis": a.base or old.get("basis") or "Asignada por el analista."}
    if a.relacionada:
        block["related"] = list(a.relacionada)
    elif old.get("related"):
        block["related"] = old["related"]
    legacy = old.get("legacy_id") or (old.get("id") if old.get("id") and old.get("id") != a.id else None)
    if legacy:
        block["legacy_id"] = legacy
    if findings.get("campaign") == block:
        return []
    findings["campaign"] = block
    state = cf.json("state")
    if state is not None and isinstance(state.get("campaign"), dict):
        state["campaign"].update({"id": a.id, "role": role})
    return [f"campaña -> {a.id} ({role})"]


def replace_ids(obj, mapping: dict, skip=SKIP_TEXT_KEYS):
    if isinstance(obj, str):
        return CAMPAIGN_TOKEN.sub(lambda m: mapping.get(m.group(0), m.group(0)), obj)
    if isinstance(obj, list):
        return [replace_ids(x, mapping, skip) for x in obj]
    if isinstance(obj, dict):
        return {k: (v if k in skip else replace_ids(v, mapping, skip)) for k, v in obj.items()}
    return obj


def op_renumber(cf: CaseFiles, a) -> list[str]:
    mapping = a.mapa_dict
    notes = []
    findings = cf.json("findings")
    camp = campaign_of(findings) if findings else None
    if camp and camp.get("legacy_id") and not a.forzar:
        return []  # ya procesado: evita encadenar renumeraciones
    if a.texto:
        for key in ("findings", "state"):
            data = cf.json(key)
            if data is not None:
                new = replace_ids(data, mapping)
                data.clear()
                data.update(new)
        text = cf.report()
        if text is not None:
            cf.set_report(CAMPAIGN_TOKEN.sub(lambda m: mapping.get(m.group(0), m.group(0)), text))
        findings = cf.json("findings")
        camp = campaign_of(findings) if findings else None
    # el id de la campaña no se tocó en el paso de texto (clave 'id' omitida): se cambia aquí
    for key in ("findings", "state"):
        data = cf.json(key)
        block = campaign_of(data) if data else None
        if block and block.get("id") in mapping:
            old = block["id"]
            block["legacy_id"] = old if key == "findings" else block.get("legacy_id", old)
            block["id"] = mapping[old]
            if isinstance(block.get("related"), list):
                block["related"] = [mapping.get(x, x) for x in block["related"]]
            if key == "findings":
                notes.append(f"campaña {old} -> {mapping[old]}")
    if a.texto and cf.changed() and not notes:
        notes.append("menciones de ID actualizadas en texto")
    return notes


def op_merge(cf: CaseFiles, a) -> list[str]:
    findings = cf.json("findings")
    camp = campaign_of(findings) if findings else None
    if not camp or camp.get("id") not in a.desde:
        return []
    old = camp["id"]
    suffix = f" Fusionada desde {old} por decisión del analista."
    basis = camp.get("basis") or ""
    camp.update({"id": a.hacia, "legacy_id": camp.get("legacy_id") or old,
                 "primary_case": a.principal_id,
                 "role": "primary" if cf.id == a.principal_id else "member",
                 "basis": basis if suffix.strip() in basis else basis + suffix})
    if a.nombre:
        camp["name"] = a.nombre
    if a.relacionada:
        camp["related"] = list(a.relacionada)
    state = cf.json("state")
    sblock = campaign_of(state) if state else None
    if sblock and sblock.get("id") == old:
        sblock["id"] = a.hacia
    return [f"campaña {old} -> {a.hacia} ({camp['role']})"]


def _is_timestamp(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _join_note(old, new: str) -> str:
    old = str(old or "").strip()
    # Las notas por defecto de la ingesta ("Pendiente ...") se sustituyen; las del agente se conservan.
    if not old or old.lower().startswith("pendiente"):
        return new
    return f"{old} | {new}"


def op_close(cf: CaseFiles, a) -> list[str]:
    """Cierra las etapas abiertas de un caso con veredicto, con la hora real del sistema."""
    state = cf.json("state")
    if state is None:
        raise CaseSetError(f"{cf.id}: no tiene analysis/state.json")
    verdict = str(state.get("verdict") or "").lower()
    if verdict not in VERDICTS:
        if a.explicit:
            raise CaseSetError(f"{cf.id}: veredicto {verdict or 'ausente'}; analiza el caso antes de cerrarlo")
        return []
    stages = state.get("stages") if isinstance(state.get("stages"), dict) else {}
    unknown = sorted(set(a.completar or []) - set(stages))
    if unknown:
        raise CaseSetError(f"{cf.id}: etapas desconocidas en --completar: {', '.join(unknown)}")
    ts = now_utc()
    fallback = next((v for v in (state.get("finalized_utc"), state.get("updated_utc")) if _is_timestamp(v)), ts)
    closed: dict[str, list[str]] = {}
    stamped = []
    for name, stage in stages.items():
        if not isinstance(stage, dict):
            continue
        status = stage.get("status")
        if status in OPEN_STAGES:
            if name == "report" and cf.report() is None:
                raise CaseSetError(f"{cf.id}: sin report/final-report.md; no se puede cerrar la etapa report")
            new = "completed" if (name in CLOSE_AS_COMPLETED or name in (a.completar or [])) else "skipped"
            if new == "completed":
                note = f"Cerrada por case_set.py cerrar ({ts}): veredicto {verdict} emitido. Ver findings.json."
            else:
                note = (f"Cerrada por case_set.py cerrar ({ts}): seguía en {status} con el veredicto ya emitido; "
                        "no consta resultado propio de la etapa. Ver findings.json.")
            stage.update({"status": new, "note": _join_note(stage.get("note"), note), "updated_utc": ts,
                          "completed_utc": ts if new == "completed" else stage.get("completed_utc")})
            if new == "completed" and not _is_timestamp(stage.get("started_utc")):
                stage["started_utc"] = ts
            closed.setdefault(new, []).append(name)
        elif status == "completed" and not _is_timestamp(stage.get("completed_utc")):
            source = stage.get("updated_utc") if _is_timestamp(stage.get("updated_utc")) else fallback
            stage["completed_utc"] = source
            stage["note"] = _join_note(stage.get("note"), f"completed_utc tomado de la última actualización "
                                                          f"registrada ({source}) por case_set.py cerrar.")
            stamped.append(name)
    notes = [f"{status}: {', '.join(names)}" for status, names in closed.items()]
    if stamped:
        notes.append(f"completed_utc rellenado: {', '.join(stamped)}")
    findings = cf.json("findings")
    items = findings.get("findings") if isinstance(findings, dict) else None
    if isinstance(items, list):
        missing = [f for f in items if isinstance(f, dict) and not _is_timestamp(f.get("created_utc"))]
        for item in missing:
            item["created_utc"] = fallback
        if missing:
            notes.append(f"created_utc rellenado en {len(missing)} hallazgo(s) con {fallback}")
    if state.get("finalized") is not True:
        state["finalized"] = True
        notes.append("finalized=true")
    if not _is_timestamp(state.get("finalized_utc")):
        # Última escritura del agente (o ahora, si no hay ninguna válida).
        state["finalized_utc"] = fallback
    if cf.changed():
        state["updated_utc"] = ts
    return notes


# ----- validación -----

def _finding_schema_issues(findings: dict) -> list[str]:
    items = findings.get("findings")
    if items is None:
        return []
    if not isinstance(items, list):
        return ["findings.findings no es una lista"]
    missing: dict[str, int] = {}
    bad = 0
    for item in items:
        if not isinstance(item, dict):
            bad += 1
            continue
        for field in REQUIRED_FINDING_FIELDS:
            value = item.get(field)
            if value in (None, "") or (field == "created_utc" and not _is_timestamp(value)):
                missing[field] = missing.get(field, 0) + 1
    issues = []
    if bad:
        issues.append(f"findings: {bad} hallazgo(s) que no son objeto")
    if missing:
        detail = ", ".join(f"{k} x{n}" for k, n in missing.items())
        issues.append(f"findings: hallazgos sin campos del esquema ({detail})")
    return issues


def validate_case(cf: CaseFiles, suggestion: str | None = None) -> list[str]:
    issues = []
    try:
        state = cf.json("state")
        findings = cf.json("findings")
    except CaseSetError as exc:
        return [str(exc)]
    sv = (state or {}).get("verdict")
    fv = (findings or {}).get("verdict")
    if state:
        for field, vocab in (("verdict", STATE_VERDICTS), ("severity", SEVERITIES), ("confidence", CONFIDENCES)):
            if state.get(field) not in vocab:
                issues.append(f"state.{field} fuera de vocabulario: {state.get(field)!r}")
        for name, stage in (state.get("stages") or {}).items():
            if isinstance(stage, dict) and stage.get("status") not in STAGE_STATUSES:
                issues.append(f"state.stages.{name}.status inválido: {stage.get('status')!r}")
        if not isinstance(state.get("finalized"), bool):
            issues.append("state.finalized no es booleano")
        stages = state.get("stages") if isinstance(state.get("stages"), dict) else {}
        open_stages = [n for n, s in stages.items() if isinstance(s, dict) and s.get("status") in OPEN_STAGES]
        if state.get("finalized") is True and open_stages:
            issues.append(f"caso finalizado con etapas abiertas: {', '.join(open_stages)} (use case_set.py cerrar)")
        undated = [n for n, s in stages.items() if isinstance(s, dict) and s.get("status") == "completed"
                   and not _is_timestamp(s.get("completed_utc"))]
        if undated:
            issues.append(f"etapas completed sin completed_utc: {', '.join(undated)} (use case_set.py cerrar)")
    if findings:
        for field, vocab in (("verdict", VERDICTS), ("severity", SEVERITIES), ("confidence", CONFIDENCES)):
            if field in findings and findings[field] not in vocab:
                issues.append(f"findings.{field} fuera de vocabulario: {findings[field]!r}")
        issues.extend(_finding_schema_issues(findings))
    hint = f"; {suggestion}" if suggestion else ""
    if sv and fv and sv != fv:
        issues.append(f"veredicto distinto: state={sv} findings={fv}")
    verdict = str(sv or fv or "")
    if findings is not None:
        raw = findings.get("campaign")
        camp = raw if isinstance(raw, dict) else None
        if isinstance(raw, str):
            issues.append("campaign en formato heredado (texto); use un bloque")
        elif raw is None and verdict in MALICIOUS:
            issues.append(f"caso malicioso sin bloque campaign{hint}")
        elif camp is not None:
            cid = camp.get("id")
            if cid is not None and not CAMPAIGN_ID.match(str(cid)):
                issues.append(f"campaign.id con formato inválido: {cid!r}")
            if camp.get("role") not in ROLES and not (cid is None and camp.get("role") is None):
                issues.append(f"campaign.role inválido: {camp.get('role')!r}")
            if cid and verdict not in MALICIOUS and verdict:
                issues.append(f"veredicto {verdict} con campaña {cid} (política: solo phishing/malware/fraud)")
            if not cid and verdict in MALICIOUS:
                issues.append(f"veredicto {verdict} sin campaña{hint}")
            if cid and camp.get("role") == "primary" and camp.get("primary_case") != cf.id:
                issues.append("role primary pero primary_case es otro caso")
            if cid and camp.get("role") == "member" and not camp.get("primary_case"):
                issues.append("role member sin primary_case")
            if not cid and camp.get("role") not in (None, "none"):
                issues.append("campaign sin id pero con role distinto de none")
    return issues


def _needs_campaign(cf: CaseFiles) -> bool:
    try:
        findings = cf.json("findings")
        verdict = verdict_of(cf)
    except CaseSetError:
        return False
    camp = campaign_of(findings) if findings else None
    return verdict in MALICIOUS and not (camp and camp.get("id"))


def campaign_suggestions(candidates: list[Path], ref_roots: list[Path]) -> dict[str, str]:
    """Sugerencia fuerte de campaign_match.py (solo lectura) para casos maliciosos sin campaña."""
    if not candidates:
        return {}
    import campaign_match  # carga diferida: solo hace falta si hay casos sin campaña
    ref_dirs = {}
    for root in ref_roots:
        for d in find_case_dirs(root):
            ref_dirs[d.resolve()] = d
    campaigns, ignore = campaign_match.build_reference(list(ref_dirs.values()), 0.02, 3)
    out = {}
    for result in campaign_match.match(candidates, campaigns, ignore, STRONG_MATCH_POINTS, 1):
        if result["suggestions"]:
            s = result["suggestions"][0]
            out[result["case_id"]] = (f"campaign_match sugiere {s['campaign']} ({s['points']} pts, principal "
                                      f"{s['primary'] or 'n/c'}): {'; '.join(s['evidence'][:3])}")
    return out


# ----- ejecución -----

def run_over(dirs: list[Path], func, aplicar: bool) -> int:
    changes = []
    errors = []
    for d in dirs:
        cf = CaseFiles(d)
        try:
            notes = func(cf)
        except CaseSetError as exc:
            errors.append(str(exc))
            continue
        if cf.changed():
            changes.append((cf, notes))
    for message in errors:
        print(f"ERROR {message}", file=sys.stderr)
    if errors:
        print("Abortado: no se escribió ningún archivo.", file=sys.stderr)
        return 2
    for cf, notes in changes:
        print(f"{'CAMBIO' if aplicar else 'PLAN  '} {cf.id}: {', '.join(notes) or 'texto'} "
              f"[{', '.join(sorted(cf.changed()))}]")
    if aplicar:
        for cf, _ in changes:
            cf.commit()
    print(f"{len(changes)} expediente(s) {'modificados' if aplicar else 'con cambios (dry-run; use --aplicar)'}",
          file=sys.stderr)
    return 0


def parse_map(items: list[str]) -> dict:
    mapping = {}
    for item in items:
        if "=" not in item:
            raise CaseSetError(f"mapa inválido: {item} (use VIEJO=NUEVO)")
        old, new = (x.strip() for x in item.split("=", 1))
        for value in (old, new):
            if not CAMPAIGN_ID.match(value):
                raise CaseSetError(f"ID de campaña inválido en el mapa: {value}")
        mapping[old] = new
    return mapping


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Edición segura de veredicto y campañas de expedientes.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def common(p, casos=True):
        p.add_argument("--raiz", type=Path, default=Path("cases"), help="Carpeta raíz de expedientes (cases)")
        p.add_argument("--aplicar", action="store_true", help="Escribe los cambios (por defecto solo muestra el plan)")
        if casos:
            p.add_argument("casos", nargs="+", help="CASE-ID completo o sufijo único (p. ej. 66aa59ef)")

    p = sub.add_parser("veredicto", help="Cambia el veredicto por revisión del analista")
    common(p)
    p.add_argument("--veredicto", required=True, choices=VERDICTS)
    p.add_argument("--severidad", choices=SEVERITIES)
    p.add_argument("--confianza", choices=CONFIDENCES)
    p.add_argument("--motivo", required=True)
    p.add_argument("--finalizar", action="store_true")
    p.add_argument("--fecha", help="AAAA-MM-DD (por defecto hoy)")

    p = sub.add_parser("campana-asignar", help="Asigna casos maliciosos a una campaña")
    common(p)
    p.add_argument("--id", required=True)
    p.add_argument("--nombre")
    p.add_argument("--principal", help="Caso principal (por defecto el primero de la lista)")
    p.add_argument("--rol", choices=("primary", "member"))
    p.add_argument("--base")
    p.add_argument("--relacionada", action="append", help="Campaña relacionada (repetible)")
    p.add_argument("--forzar", action="store_true")

    p = sub.add_parser("campana-quitar", help="Retira la campaña de los casos")
    common(p)
    p.add_argument("--motivo", default="Campaña retirada por el analista.")

    p = sub.add_parser("campana-renumerar", help="Renumera campañas según un mapa")
    common(p, casos=False)
    p.add_argument("--mapa", action="append", required=True, help="VIEJO=NUEVO (repetible)")
    p.add_argument("--texto", action="store_true", help="También actualiza menciones en findings/state/informe")
    p.add_argument("--forzar", action="store_true", help="Reprocesa casos que ya tienen legacy_id")

    p = sub.add_parser("campana-fusionar", help="Fusiona campañas")
    common(p, casos=False)
    p.add_argument("--desde", nargs="+", required=True)
    p.add_argument("--hacia", required=True)
    p.add_argument("--principal", required=True)
    p.add_argument("--nombre")
    p.add_argument("--relacionada", action="append")

    p = sub.add_parser("cerrar", help="Cierra con la hora real las etapas abiertas de casos con veredicto")
    p.add_argument("--raiz", type=Path, default=Path("cases"), help="Carpeta raíz de expedientes (cases)")
    p.add_argument("--aplicar", action="store_true", help="Escribe los cambios (por defecto solo muestra el plan)")
    p.add_argument("casos", nargs="*",
                   help="CASE-ID o sufijo único; sin casos, todos los que tengan veredicto bajo --raiz")
    p.add_argument("--completar", action="append", metavar="ETAPA",
                   help="Etapa abierta que se cierra como completed en vez de skipped (repetible)")

    p = sub.add_parser("validar", help="Valida vocabulario y coherencia")
    p.add_argument("--raiz", type=Path, default=Path("cases"))
    p.add_argument("--ref", type=Path, action="append",
                   help="Carpeta(s) con campañas para sugerir la de los casos maliciosos sin campaña (por defecto --raiz)")
    p.add_argument("--estricto", action="store_true", help="Código 1 si hay problemas")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if not args.raiz.is_dir():
            raise CaseSetError(f"no existe la carpeta {args.raiz}")
        if args.cmd == "cerrar":
            args.explicit = bool(args.casos)
            dirs = resolve_cases(args.raiz, args.casos) if args.casos else find_case_dirs(args.raiz)
            return run_over(dirs, lambda cf: op_close(cf, args), args.aplicar)
        if args.cmd == "validar":
            total = 0
            dirs = find_case_dirs(args.raiz)
            files = [CaseFiles(d) for d in dirs]
            hints = campaign_suggestions([cf.dir for cf in files if _needs_campaign(cf)],
                                         args.ref or [args.raiz])
            for cf in files:
                for issue in validate_case(cf, hints.get(cf.id)):
                    print(f"{cf.id}: {issue}")
                    total += 1
            print(f"{len(dirs)} expedientes revisados, {total} problema(s)", file=sys.stderr)
            return 1 if (total and args.estricto) else 0
        if args.cmd == "veredicto":
            return run_over(resolve_cases(args.raiz, args.casos), lambda cf: op_verdict(cf, args), args.aplicar)
        if args.cmd == "campana-asignar":
            args.principal_dirs = resolve_cases(args.raiz, [args.principal or args.casos[0]])
            return run_over(resolve_cases(args.raiz, args.casos), lambda cf: op_assign(cf, args), args.aplicar)
        if args.cmd == "campana-quitar":
            return run_over(resolve_cases(args.raiz, args.casos), lambda cf: op_clear(cf, args), args.aplicar)
        if args.cmd == "campana-renumerar":
            args.mapa_dict = parse_map(args.mapa)
            return run_over(find_case_dirs(args.raiz), lambda cf: op_renumber(cf, args), args.aplicar)
        if args.cmd == "campana-fusionar":
            for value in args.desde + [args.hacia]:
                if not CAMPAIGN_ID.match(value):
                    raise CaseSetError(f"ID de campaña inválido: {value}")
            args.principal_id = resolve_cases(args.raiz, [args.principal])[0].name
            return run_over(find_case_dirs(args.raiz), lambda cf: op_merge(cf, args), args.aplicar)
    except CaseSetError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
