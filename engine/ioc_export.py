#!/usr/bin/env python3
"""Lista consolidada de IOC para bloqueo, a partir de los findings.json de los expedientes.

Solo lectura y sin red. Recorre las rutas indicadas, toma los casos phishing/malware/fraud (opcionalmente
suspicious) y reúne los IOC de `iocs_for_blocking` (acción "bloquear") e `iocs_for_monitoring` ("monitorear").
Deduplica, une campañas y casos, y aplica reglas para no proponer bloqueos peligrosos:

  - Dominios de plataformas compartidas (share.google, sendgrid.net, docusign.net, microsoft.com...): se excluyen
    ("excluido_compartido"); una URL exacta con ruta sí se puede bloquear.
  - Hostings con subdominio por cliente (cloudapp.azure.com, host.secureserver.net...): se bloquea el host exacto.
  - Las URL se limpian: sin query ni fragmento, y sin rutas que contengan el correo de la víctima.
  - IPs de grandes proveedores (Google, Microsoft, SES...) o privadas: "monitorear"/"excluido".
  - IOC cuyo contexto dice solo vigilar/monitorear/opcional pasan a "monitorear".

Columnas: tipo, valor, accion, campanas, casos, veredictos, primer_visto, ultimo_visto, notas.

Ejemplos:
  ioc_export.py cases\\2026\\10 cases\\2026\\11 --output storage\\ioc-bloqueo.csv
  ioc_export.py cases\\2026\\11 --formato txt --solo-campana CMP-202611-01
  ioc_export.py cases\\2026\\11 --incluir-suspicious --nobloquear mi-lista.txt
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from case_report import MALICIOUS, find_case_dirs  # noqa: E402
from ioc_common import (MONITOR_HINT, SHARED_IP_PREFIXES, SHARED_PLATFORMS, SPECIFIC_SUFFIXES,  # noqa: E402
                        findings_iocs, host_of, is_private_ip, registrable, sanitize_url)

COLUMNS = ["tipo", "valor", "accion", "campanas", "casos", "veredictos", "primer_visto", "ultimo_visto", "notas"]
ACTION_ORDER = {"bloquear": 0, "monitorear": 1, "excluido_compartido": 2, "excluido": 3}


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def load_extra_shared(path: Path | None) -> set[str]:
    if not path:
        return set()
    lines = path.read_text(encoding="utf-8").splitlines()
    return {ln.strip().lower() for ln in lines if ln.strip() and not ln.strip().startswith("#")}


def is_specific_host(host: str) -> bool:
    return any(host.endswith("." + s) for s in SPECIFIC_SUFFIXES)


def decide(kind: str, value: str, section: str, context: str, shared: set[str]) -> tuple[str, str, str]:
    """(valor_normalizado, acción, nota)."""
    note = ""
    if kind == "sha256":
        value = value.lower()
    elif kind in ("domain", "email"):
        value = value.lower().rstrip(".")
    elif kind == "url":
        value, changed = sanitize_url(value)
        if changed:
            note = "sin query/datos de víctima"
    action = "bloquear" if section == "bloquear" else "monitorear"
    if MONITOR_HINT.search(context or ""):
        action = "monitorear"

    if kind == "domain":
        host = value
        if is_specific_host(host):
            note = (note + "; " if note else "") + "host exacto (no bloquear el dominio padre)"
        elif host in shared or registrable(host) in shared:
            return value, "excluido_compartido", "plataforma compartida"
    elif kind == "url":
        host = host_of(value)
        path = urlsplit(value).path
        if (host in shared or registrable(host) in shared) and not is_specific_host(host):
            if not path.strip("/"):
                return value, "excluido_compartido", "URL raíz de plataforma compartida"
            note = (note + "; " if note else "") + "bloquear solo la URL, no el dominio"
    elif kind == "ip":
        if is_private_ip(value):
            return value, "excluido", "IP privada"
        if value.startswith(SHARED_IP_PREFIXES):
            return value, "monitorear" if action == "bloquear" else action, "IP de proveedor compartido"
    elif kind == "email":
        dom = value.rsplit("@", 1)[-1]
        if registrable(dom) in shared and dom in ("sendgrid.net", "amazonses.com"):
            return value, "excluido_compartido", "remitente de plataforma compartida"
    return value, action, note


def collect(roots: list[Path], verdicts: set[str], shared: set[str], only_campaign: str | None):
    rows: dict[tuple[str, str], dict] = {}
    scanned = skipped = 0
    for root in roots:
        for case_dir in find_case_dirs(root):
            state = _read_json(case_dir / "analysis" / "state.json", {})
            findings = _read_json(case_dir / "analysis" / "findings.json", {})
            verdict = str(state.get("verdict") or findings.get("verdict") or "").lower()
            if verdict not in verdicts:
                continue
            camp = findings.get("campaign") if isinstance(findings.get("campaign"), dict) else {}
            campaign = camp.get("id") or ""
            if only_campaign and campaign != only_campaign:
                continue
            scanned += 1
            summary = _read_json(case_dir / "summary.json", {})
            case_id = summary.get("case_id") or case_dir.name
            date = str(summary.get("date", ""))[:10]
            for ioc in findings_iocs(findings):
                if ioc["type"] == "message_id":
                    skipped += 1
                    continue
                value, action, note = decide(ioc["type"], ioc["value"], ioc["section"], ioc["context"], shared)
                key = (ioc["type"], value)
                row = rows.setdefault(key, {"tipo": ioc["type"], "valor": value, "accion": action,
                                            "campanas": set(), "casos": set(), "veredictos": set(),
                                            "fechas": [], "notas": set()})
                if ACTION_ORDER[action] < ACTION_ORDER[row["accion"]]:
                    row["accion"] = action       # el más restrictivo para bloquear gana si algún caso lo pide
                if campaign:
                    row["campanas"].add(campaign)
                row["casos"].add(case_id)
                row["veredictos"].add(verdict)
                if date:
                    row["fechas"].append(date)
                if note:
                    row["notas"].add(note)
    return rows, scanned, skipped


def finalize(rows: dict) -> list[dict]:
    out = []
    for row in rows.values():
        dates = sorted(row["fechas"])
        out.append({"tipo": row["tipo"], "valor": row["valor"], "accion": row["accion"],
                    "campanas": " ".join(sorted(row["campanas"])), "casos": len(row["casos"]),
                    "veredictos": " ".join(sorted(row["veredictos"])),
                    "primer_visto": dates[0] if dates else "", "ultimo_visto": dates[-1] if dates else "",
                    "notas": "; ".join(sorted(row["notas"]))})
    out.sort(key=lambda r: (ACTION_ORDER[r["accion"]], r["tipo"], r["valor"]))
    return out


def render_csv(rows: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def render_txt(rows: list[dict]) -> str:
    out = []
    for kind in ("domain", "url", "ip", "email", "sha256"):
        values = [r["valor"] for r in rows if r["tipo"] == kind and r["accion"] == "bloquear"]
        if values:
            out.append(f"# {kind} ({len(values)})")
            out.extend(values)
            out.append("")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Lista consolidada de IOC para bloqueo (solo lectura).")
    parser.add_argument("rutas", type=Path, nargs="+", help="Carpetas con expedientes (p. ej. cases\\2026\\11)")
    parser.add_argument("--formato", choices=["csv", "json", "txt"], default="csv",
                        help="txt: solo valores a bloquear, agrupados por tipo")
    parser.add_argument("--incluir-suspicious", action="store_true", help="Incluye también casos suspicious")
    parser.add_argument("--solo-campana", help="Solo los casos de esta campaña (p. ej. CMP-202611-01)")
    parser.add_argument("--solo-bloquear", action="store_true", help="Omite filas monitorear/excluido")
    parser.add_argument("--nobloquear", type=Path,
                        help="Archivo con dominios adicionales a no bloquear (uno por línea, # comentarios)")
    parser.add_argument("--output", type=Path, help="Archivo de salida (UTF-8; CSV con BOM para Excel)")
    args = parser.parse_args(argv)
    for r in args.rutas:
        if not r.is_dir():
            parser.error(f"no existe la carpeta {r}")

    verdicts = set(MALICIOUS) | ({"suspicious"} if args.incluir_suspicious else set())
    shared = set(SHARED_PLATFORMS) | load_extra_shared(args.nobloquear)
    rows, scanned, skipped = collect(args.rutas, verdicts, shared, args.solo_campana)
    result = finalize(rows)
    if args.solo_bloquear:
        result = [r for r in result if r["accion"] == "bloquear"]

    if args.formato == "csv":
        text = render_csv(result)
    elif args.formato == "json":
        text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    else:
        text = render_txt(result)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8-sig" if args.formato == "csv" else "utf-8")
    else:
        sys.stdout.write(text)
    counts = Counter((r["accion"], r["tipo"]) for r in result)
    print(f"{scanned} casos revisados, {len(result)} IOC únicos ({skipped} Message-ID omitidos)", file=sys.stderr)
    for (action, kind), n in sorted(counts.items(), key=lambda x: (ACTION_ORDER[x[0][0]], x[0][1])):
        print(f"  {action:20} {kind:8} {n}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
