#!/usr/bin/env python3
"""Índice compacto de expedientes para agrupar campañas sin leer cada summary.json.

Solo lectura y sin red. Por expediente toma de summary.json y extracted/ el remitente, la autenticación
(SPF/DKIM/DMARC), el asunto, los dominios de destino de los enlaces, los adjuntos y el riesgo del escaneo
estático. Agrupa con una clave determinista y muestra una línea por caso. No modifica ningún expediente.

Clave de grupo (--agrupar auto, por defecto):
  1. Si algún dominio de enlace (no común) lo comparten varios casos, el grupo es "H:<dominio>"
     (se elige el dominio compartido por más casos).
  2. Si no, "S:<dominio del remitente>|<asunto normalizado>".
Un dominio es "común" si aparece en más del --umbral-comun (5 %) de los casos (p. ej. microsoft.com);
se ignora como clave y se lista aparte.

Ejemplos:
  case_index.py cases\\2026\\10
  case_index.py cases\\2026\\10 --solo-grupos --output storage\\indice-octubre.txt
  case_index.py cases\\2026\\10 --agrupar remitente --formato json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from email.utils import parseaddr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from case_report import find_case_dirs  # noqa: E402

RISK_ORDER = {"high": 0, "medium": 1, "review": 2, "low": 3, "none": 4, "unknown": 5}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne"}


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def registrable(host: str) -> str:
    """Dominio registrable aproximado (sin lista de sufijos públicos)."""
    host = (host or "").lower().strip(".")
    if re.fullmatch(r"[\d.]+", host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def normalize_subject(subject: str) -> str:
    text = re.sub(r"^\s*((re|fw|fwd|rv|rf)\s*:\s*)+", "", (subject or "").lower())
    text = re.sub(r"\d+", "#", text)
    words = re.sub(r"[^\w#]+", " ", text).split()
    return " ".join(words[:8])


def _auth(headers: dict) -> str:
    values = (headers or {}).get("Authentication-Results") or []
    text = " ".join(values) if isinstance(values, list) else str(values)
    found = []
    for name in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{name}=(\w+)", text, re.IGNORECASE)
        found.append(f"{name}={match.group(1).lower()}" if match else f"{name}=?")
    return " ".join(found)


def load_entry(case_dir: Path) -> dict:
    summary = _read_json(case_dir / "summary.json", {})
    urls = _read_json(case_dir / "extracted" / "urls.json", [])
    atts = _read_json(case_dir / "extracted" / "attachments.json", [])
    verdict = _read_json(case_dir / "analysis" / "state.json", {}).get("verdict", "") if \
        (case_dir / "analysis" / "state.json").is_file() else ""
    _, sender_addr = parseaddr(summary.get("sender", ""))
    sender_domain = sender_addr.rsplit("@", 1)[-1].lower() if "@" in sender_addr else ""
    link_domains = sorted({registrable(u.get("host", "")) for u in urls if isinstance(u, dict) and u.get("host")
                           and not all(str(s).startswith("html:img") for s in u.get("sources") or [""])})
    attachments = [f"{a.get('original_name', '?')}#{str(a.get('sha256', ''))[:8]}"
                   for a in atts if isinstance(a, dict)]
    scan = summary.get("static_scan") or {}
    state_stages = (_read_json(case_dir / "analysis" / "state.json", {}).get("stages") or {})
    failed_stages = sorted(name for name, st in state_stages.items()
                           if isinstance(st, dict) and st.get("status") == "failed")
    return {
        "failed_stages": failed_stages,
        "case_id": summary.get("case_id") or case_dir.name,
        "date": str(summary.get("date", ""))[:16],
        "sender": " ".join(str(summary.get("sender", "")).split()),
        "sender_domain": sender_domain,
        "subject": " ".join(str(summary.get("subject", "")).split()),
        "subject_norm": normalize_subject(summary.get("subject", "")),
        "auth": _auth((summary.get("key_headers") or {})),
        "link_domains": link_domains,
        "attachments": attachments,
        "risk": scan.get("overall_risk", "unknown"),
        "escalate": bool(scan.get("escalate_to_remnux") or scan.get("integrity_alerts")),
        "analyzed": verdict not in ("", "pending"),
        "verdict": verdict or "pending",
    }


def common_domains(entries: list[dict], threshold: float) -> set[str]:
    limit = max(10, int(len(entries) * threshold))
    counts = Counter(d for e in entries for d in e["link_domains"])
    return {d for d, n in counts.items() if n > limit}


def assign_groups(entries: list[dict], mode: str, threshold: float = 0.05) -> set[str]:
    """Asigna e['group'] y devuelve los dominios comunes ignorados."""
    common = common_domains(entries, threshold)
    host_cases: dict[str, int] = Counter(d for e in entries for d in e["link_domains"] if d not in common)
    for e in entries:
        sender_key = f"S:{e['sender_domain'] or '?'}|{e['subject_norm']}"
        if mode == "remitente":
            e["group"] = f"R:{e['sender_domain'] or '?'}"
        elif mode == "asunto":
            e["group"] = sender_key
        else:
            shared = [(host_cases[d], d) for d in e["link_domains"] if d not in common and host_cases[d] >= 2]
            if shared:
                e["group"] = "H:" + sorted(shared, key=lambda x: (-x[0], x[1]))[0][1]
            elif mode == "host":
                e["group"] = "H:(sin dominio compartido)"
            else:
                e["group"] = sender_key
    return common


def group_entries(entries: list[dict]) -> list[tuple[str, list[dict]]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for e in entries:
        groups[e["group"]].append(e)

    def best_risk(items):
        return min(RISK_ORDER.get(i["risk"], 5) for i in items)

    ordered = sorted(groups.items(), key=lambda kv: (best_risk(kv[1]), -len(kv[1]), kv[0]))
    return [(k, sorted(v, key=lambda e: (RISK_ORDER.get(e["risk"], 5), e["date"], e["case_id"]))) for k, v in ordered]


def _short(case_id: str) -> str:
    return case_id.removeprefix("CASE-")


def render_text(groups, total: int, common: set[str], solo_grupos: bool, max_por_grupo: int) -> str:
    out = [f"Casos: {total} | Grupos: {len(groups)} | Dominios comunes ignorados: "
           + (", ".join(sorted(common)) or "ninguno"), ""]
    for key, items in groups:
        risks = Counter(i["risk"] for i in items)
        pending = sum(1 for i in items if not i["analyzed"])
        out.append(f"## {key} | {len(items)} caso(s) | pendientes {pending} | riesgo "
                   + ", ".join(f"{r} {n}" for r, n in sorted(risks.items(), key=lambda x: RISK_ORDER.get(x[0], 5)))
                   + (" | ESCALAR" if any(i["escalate"] for i in items) else ""))
        if solo_grupos:
            sample = items[0]
            out.append(f"   ej: {_short(sample['case_id'])} | {sample['sender'][:60]} | {sample['subject'][:90]}")
            continue
        for i in items[:max_por_grupo]:
            adj = ",".join(i["attachments"])[:80] or "-"
            out.append(f"- {_short(i['case_id'])} | {i['date']} | {i['sender'][:50]} | {i['subject'][:70]} | "
                       f"{i['auth']} | {adj} | {i['risk']} | {','.join(i['link_domains'][:4]) or '-'}")
        if len(items) > max_por_grupo:
            out.append(f"  ... {len(items) - max_por_grupo} más")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Índice y agrupación compacta de expedientes (solo lectura).")
    parser.add_argument("ruta", type=Path, help="Carpeta raíz (p. ej. cases\\2026\\10)")
    parser.add_argument("--agrupar", choices=["auto", "remitente", "asunto", "host"], default="auto")
    parser.add_argument("--umbral-comun", type=float, default=0.05,
                        help="Fracción de casos sobre la que un dominio se considera común (0.05)")
    parser.add_argument("--solo-pendientes", action="store_true",
                        help="Excluye los casos que ya tienen veredicto (state.json distinto de pending)")
    parser.add_argument("--lote", type=int, metavar="N",
                        help="Imprime solo el lote N (1 = primero) de la lista plana de casos, en el orden de grupos")
    parser.add_argument("--tamano", type=int, default=15, help="Casos por lote con --lote (15)")
    parser.add_argument("--volcar-lotes", type=Path, metavar="DIR",
                        help="Escribe en DIR los primeros --n-lotes lotes como lote-NN.txt (reemplaza a --lote)")
    parser.add_argument("--n-lotes", type=int, default=5, help="Cantidad de lotes con --volcar-lotes (5)")
    parser.add_argument("--solo-fallidos", action="store_true",
                        help="Lista solo los casos con alguna etapa en 'failed' (caso | veredicto | etapas)")
    parser.add_argument("--solo-grupos", action="store_true", help="Una línea de ejemplo por grupo")
    parser.add_argument("--max-por-grupo", type=int, default=50)
    parser.add_argument("--formato", choices=["texto", "json"], default="texto")
    parser.add_argument("--output", type=Path, help="Archivo de salida (UTF-8); por defecto, la consola")
    args = parser.parse_args(argv)
    if not args.ruta.is_dir():
        parser.error(f"no existe la carpeta {args.ruta}")

    entries = [load_entry(d) for d in find_case_dirs(args.ruta)]
    if args.solo_pendientes:
        entries = [e for e in entries if not e["analyzed"]]
    if args.solo_fallidos:
        failed = [e for e in entries if e["failed_stages"]]
        lines = [f"Casos con etapas failed: {len(failed)} de {len(entries)}"]
        lines += [f"{e['case_id']} | {e['verdict']} | {','.join(e['failed_stages'])} | {e['sender'][:40]} | "
                  f"{e['subject'][:50]}" for e in sorted(failed, key=lambda x: x["case_id"])]
        text = "\n".join(lines) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        return 0
    common = assign_groups(entries, args.agrupar, args.umbral_comun)
    groups = group_entries(entries)
    if args.volcar_lotes is not None:
        if args.tamano < 1 or args.n_lotes < 1:
            parser.error("--tamano y --n-lotes deben ser >= 1")
        flat = [e for _, items in groups for e in items]
        args.volcar_lotes.mkdir(parents=True, exist_ok=True)
        for n in range(1, args.n_lotes + 1):
            part = flat[(n - 1) * args.tamano: n * args.tamano]
            if not part:
                break
            lines = [f"Lote {n}: {len(part)} de {len(flat)} casos (tamaño {args.tamano})"]
            for e in part:
                lines.append(f"{e['case_id']} | {e['group']} | {e['sender'][:45]} | {e['subject'][:60]} | "
                             f"{e['auth']} | {e['risk']}")
            (args.volcar_lotes / f"lote-{n:02d}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"{len(flat)} casos -> {args.volcar_lotes}", file=sys.stderr)
        return 0
    if args.lote is not None:
        if args.lote < 1 or args.tamano < 1:
            parser.error("--lote y --tamano deben ser >= 1")
        flat = [e for _, items in groups for e in items]
        part = flat[(args.lote - 1) * args.tamano: args.lote * args.tamano]
        lines = [f"Lote {args.lote}: {len(part)} de {len(flat)} casos (tamaño {args.tamano})"]
        for e in part:
            lines.append(f"{e['case_id']} | {e['group']} | {e['sender'][:45]} | {e['subject'][:60]} | "
                         f"{e['auth']} | {e['risk']}")
        text = "\n".join(lines) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        return 0
    if args.formato == "json":
        text = json.dumps({"total": len(entries), "common_domains": sorted(common),
                           "groups": [{"key": k, "cases": [e["case_id"] for e in v]} for k, v in groups]},
                          ensure_ascii=False, indent=2) + "\n"
    else:
        text = render_text(groups, len(entries), common, args.solo_grupos, args.max_por_grupo)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"{len(entries)} casos, {len(groups)} grupos -> {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
