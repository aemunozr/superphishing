#!/usr/bin/env python3
"""Sugiere la campaña de casos sin campaña comparando sus indicadores con los de las campañas existentes.

Solo lectura y sin red. No asigna nada: imprime sugerencias con la evidencia; la asignación se hace con
`case_set.py campana-asignar`.

Indicadores por caso (de extracted/ y de los IOC de findings.json): hash SHA-256 de adjuntos, hosts y dominios de
los enlaces (sin imágenes), IPs públicas, dominio del remitente (sin correo gratuito) y la "forma" del host
(p. ej. #.#.#.#.host.secureserver.net). Los indicadores que aparecen en más del --max-df de los casos o en
varias campañas distintas se ignoran por ser infraestructura común.

Puntaje: sha256 10, host exacto 6, IP 5, dominio 4, remitente 3, forma de host 3, técnica compartida (acortadores) 1.
Confianza: alta >= 10, media >= 5, baja en otro caso.

Ejemplos:
  campaign_match.py cases\\2026\\11 --ref cases\\2026
  campaign_match.py cases\\2026\\11 --caso 66aa59ef --ref cases\\2026 --formato json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from email.utils import parseaddr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from case_report import MALICIOUS, find_case_dirs  # noqa: E402
from ioc_common import (FREEMAIL, SHARED_PLATFORMS, SPECIFIC_SUFFIXES, classify, findings_iocs,  # noqa: E402
                        host_of, host_shape, is_private_ip, registrable)

WEAK_TECHNIQUE = {"share.google", "goo.su", "rebrand.ly", "qrc.sh", "qrc-ai.com", "bit.ly", "tinyurl.com"}
WEIGHTS = {"sha256": 10, "host": 6, "ip": 5, "domain": 4, "sender": 3, "shape": 3, "technique": 1}
KINDS = ("sha256", "host", "ip", "domain", "sender", "shape", "technique")


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def empty_signature() -> dict:
    return {k: set() for k in KINDS}


def add_host(sig: dict, host: str) -> None:
    host = (host or "").lower().strip(".")
    if not host:
        return
    reg = registrable(host)
    if classify(host) == "ip":
        if not is_private_ip(host):
            sig["ip"].add(host)
        return
    if reg in WEAK_TECHNIQUE:
        sig["technique"].add(reg)
        return
    if reg in SHARED_PLATFORMS and not any(host.endswith("." + s) for s in SPECIFIC_SUFFIXES):
        return          # plataforma compartida (www.google.com, *.sendgrid.net...): no identifica una campaña
    sig["host"].add(host)
    if not any(host.endswith("." + s) for s in SPECIFIC_SUFFIXES):   # hosting por cliente: el dominio padre no identifica
        sig["domain"].add(reg)
    shape = host_shape(host)
    if shape != host:
        sig["shape"].add(shape)


def case_signature(case_dir: Path) -> dict:
    sig = empty_signature()
    summary = _read_json(case_dir / "summary.json", {})
    _, addr = parseaddr(summary.get("sender", ""))
    if "@" in addr:
        dom = addr.rsplit("@", 1)[-1].lower()
        if dom not in FREEMAIL and registrable(dom) not in SHARED_PLATFORMS:
            sig["sender"].add(dom)
    for url in _read_json(case_dir / "extracted" / "urls.json", []):
        if not isinstance(url, dict) or not url.get("host"):
            continue
        if all(str(s).startswith("html:img") for s in (url.get("sources") or [""])):
            continue
        add_host(sig, url["host"])
    for att in _read_json(case_dir / "extracted" / "attachments.json", []):
        if isinstance(att, dict) and att.get("sha256"):
            sig["sha256"].add(str(att["sha256"]).lower())
    findings = _read_json(case_dir / "analysis" / "findings.json", {})
    for ioc in findings_iocs(findings):
        value, kind = ioc["value"], ioc["type"]
        if kind == "sha256":
            sig["sha256"].add(value.lower())
        elif kind == "ip":
            if not is_private_ip(value):
                sig["ip"].add(value)
        elif kind == "url":
            add_host(sig, host_of(value))
        elif kind == "domain":
            add_host(sig, value)
        elif kind == "email":
            dom = value.rsplit("@", 1)[-1].lower()
            if dom not in FREEMAIL and registrable(dom) not in SHARED_PLATFORMS:
                sig["sender"].add(dom)
    return sig


def case_meta(case_dir: Path) -> dict:
    summary = _read_json(case_dir / "summary.json", {})
    state = _read_json(case_dir / "analysis" / "state.json", {})
    findings = _read_json(case_dir / "analysis" / "findings.json", {})
    camp = findings.get("campaign") if isinstance(findings.get("campaign"), dict) else {}
    return {"case_id": summary.get("case_id") or case_dir.name,
            "verdict": str(state.get("verdict") or findings.get("verdict") or "pending").lower(),
            "subject": " ".join(str(summary.get("subject", "")).split()),
            "campaign": camp.get("id"), "role": camp.get("role"), "name": camp.get("name"),
            "primary": camp.get("primary_case")}


def build_reference(ref_dirs: list[Path], max_df: float, max_campaigns: int):
    """Firma por campaña e indicadores ignorados por ser comunes."""
    campaigns: dict[str, dict] = {}
    df = Counter()
    total = 0
    case_sigs: dict[str, tuple[dict, dict]] = {}
    for d in ref_dirs:
        sig, meta = case_signature(d), case_meta(d)
        case_sigs[meta["case_id"]] = (sig, meta)
        total += 1
        for kind in KINDS:
            for item in sig[kind]:
                df[(kind, item)] += 1
        if meta["campaign"]:
            c = campaigns.setdefault(meta["campaign"], {"id": meta["campaign"], "name": meta["name"], "primary": None,
                                                        "cases": [], "sig": empty_signature()})
            c["cases"].append(meta["case_id"])
            if meta["role"] == "primary":
                c["primary"] = meta["case_id"]
            c["name"] = c["name"] or meta["name"]
            for kind in KINDS:
                c["sig"][kind] |= sig[kind]
    in_campaigns = Counter()
    for c in campaigns.values():
        for kind in KINDS:
            for item in c["sig"][kind]:
                in_campaigns[(kind, item)] += 1
    limit = max(5, int(total * max_df))
    ignore = {key for key, n in df.items() if n > limit and key[0] != "sha256"}
    ignore |= {key for key, n in in_campaigns.items() if n > max_campaigns and key[0] not in ("sha256", "technique")}
    return campaigns, ignore


def score(cand: dict, camp_sig: dict, ignore: set) -> tuple[int, list[str]]:
    total, hits = 0, []
    covered = set()
    for item in sorted(cand["sha256"] & camp_sig["sha256"]):
        total += WEIGHTS["sha256"]
        hits.append(f"sha256 {item[:12]}…")
    for item in sorted(x for x in cand["host"] & camp_sig["host"] if ("host", x) not in ignore):
        total += WEIGHTS["host"]
        covered.add(registrable(item))
        hits.append(f"host {item}")
    for item in sorted(x for x in cand["ip"] & camp_sig["ip"] if ("ip", x) not in ignore):
        total += WEIGHTS["ip"]
        hits.append(f"ip {item}")
    for item in sorted(x for x in cand["domain"] & camp_sig["domain"] if ("domain", x) not in ignore):
        if item in covered:
            continue
        total += WEIGHTS["domain"]
        hits.append(f"dominio {item}")
    for item in sorted(x for x in cand["sender"] & camp_sig["sender"] if ("sender", x) not in ignore):
        total += WEIGHTS["sender"]
        hits.append(f"remitente {item}")
    for item in sorted(x for x in cand["shape"] & camp_sig["shape"] if ("shape", x) not in ignore):
        total += WEIGHTS["shape"]
        hits.append(f"patrón {item}")
    for item in sorted(cand["technique"] & camp_sig["technique"]):
        total += WEIGHTS["technique"]
        hits.append(f"técnica {item}")
    return total, hits


def confidence(points: int) -> str:
    return "alta" if points >= 10 else "media" if points >= 5 else "baja"


def match(candidates: list[Path], campaigns: dict, ignore: set, minimum: int, top: int) -> list[dict]:
    results = []
    for d in candidates:
        sig, meta = case_signature(d), case_meta(d)
        ranked = []
        for c in campaigns.values():
            points, hits = score(sig, c["sig"], ignore)
            if points >= minimum:
                ranked.append({"campaign": c["id"], "name": c["name"], "points": points,
                               "confidence": confidence(points), "evidence": hits,
                               "primary": c["primary"], "cases": len(c["cases"])})
        ranked.sort(key=lambda r: (-r["points"], r["campaign"]))
        results.append({"case_id": meta["case_id"], "verdict": meta["verdict"], "subject": meta["subject"],
                        "suggestions": ranked[:top]})
    return results


def render_text(results: list[dict]) -> str:
    out = []
    for r in results:
        out.append(f"{r['case_id']} | {r['verdict']} | {r['subject'][:70]}")
        if not r["suggestions"]:
            out.append("   sin coincidencias: posible campaña nueva")
        for s in r["suggestions"]:
            out.append(f"   -> {s['campaign']} ({s['confidence']}, {s['points']} pts, {s['cases']} caso(s); "
                       f"principal {s['primary'] or 'n/c'}): {'; '.join(s['evidence'][:6])}")
    matched = sum(1 for r in results if r["suggestions"])
    out.append("")
    out.append(f"{len(results)} caso(s) evaluados: {matched} con sugerencia, {len(results) - matched} sin coincidencias")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sugiere campañas para casos sin campaña (solo lectura).")
    parser.add_argument("ruta", type=Path, help="Carpeta con los casos a evaluar (p. ej. cases\\2026\\11)")
    parser.add_argument("--ref", type=Path, action="append",
                        help="Carpeta(s) de referencia con campañas existentes (por defecto, la misma ruta)")
    parser.add_argument("--caso", action="append", help="Evalúa solo estos casos (ID o sufijo)")
    parser.add_argument("--todos", action="store_true", help="Evalúa todo caso sin campaña, sea cual sea el veredicto")
    parser.add_argument("--min", type=int, default=3, dest="minimum", help="Puntaje mínimo a mostrar (3)")
    parser.add_argument("--top", type=int, default=3, help="Sugerencias por caso (3)")
    parser.add_argument("--max-df", type=float, default=0.02,
                        help="Fracción de casos sobre la que un indicador se considera común (0.02)")
    parser.add_argument("--max-campanas", type=int, default=3,
                        help="Un indicador presente en más campañas que esto se ignora (3)")
    parser.add_argument("--formato", choices=["texto", "json"], default="texto")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if not args.ruta.is_dir():
        parser.error(f"no existe la carpeta {args.ruta}")

    cand_dirs = find_case_dirs(args.ruta)
    ref_dirs = {}
    for root in (args.ref or [args.ruta]):
        for d in find_case_dirs(root):
            ref_dirs[d.resolve()] = d
    campaigns, ignore = build_reference(list(ref_dirs.values()), args.max_df, args.max_campanas)

    if args.caso:
        wanted = []
        for item in args.caso:
            hits = [d for d in cand_dirs if d.name == item or d.name.endswith(item)]
            if len(hits) != 1:
                parser.error(f"{item}: {'no existe' if not hits else 'es ambiguo'} bajo {args.ruta}")
            wanted.append(hits[0])
        candidates = wanted
    else:
        candidates = []
        for d in cand_dirs:
            meta = case_meta(d)
            if meta["campaign"]:
                continue
            if args.todos or meta["verdict"] in MALICIOUS or meta["verdict"] == "pending":
                candidates.append(d)
    results = match(candidates, campaigns, ignore, args.minimum, args.top)
    text = (json.dumps(results, ensure_ascii=False, indent=2) + "\n") if args.formato == "json" else render_text(results)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"{len(results)} caso(s) -> {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
