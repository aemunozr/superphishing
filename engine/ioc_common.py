"""Utilidades compartidas por campaign_match.py e ioc_export.py: clasificación y normalización de IOC.

Solo lectura, sin red. Lee los bloques `iocs_for_blocking` e `iocs_for_monitoring` de findings.json, cuyo formato
varía entre expedientes: lista de {type, value, context}, diccionario {domains, urls, ips, ...} o lista de texto.
"""
from __future__ import annotations

import base64
import re
from urllib.parse import urlsplit, urlunsplit

FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "yahoo.es",
            "icloud.com", "proton.me", "protonmail.com", "aol.com", "msn.com", "163.com", "126.com", "qq.com",
            "mail.ru", "inbox.ru", "yandex.ru", "gmx.com", "hotmail.es"}

# Dominios de plataformas compartidas: no se bloquea el dominio completo (sí una URL exacta o una cuenta).
SHARED_PLATFORMS = {
    "share.google", "google.com", "google.cl", "googleapis.com", "googleusercontent.com", "gstatic.com",
    "goo.gl", "microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com", "sharepoint.com",
    "onedrive.com", "cloud.microsoft", "windows.net", "azure.com", "sendgrid.net", "sparkpostmail.com",
    "amazonaws.com", "amazonses.com", "cloudfront.net", "cloudflare.com", "docusign.net", "docusign.com",
    "mandrillapp.com", "mailchimp.com", "list-manage.com", "hubspot.com", "hubspot.net", "hs-sites.com",
    "hs-sales-engage.com", "qualtrics.com", "salesforce.com", "force.com", "linkedin.com", "facebook.com",
    "instagram.com", "twitter.com", "x.com", "youtube.com", "wikimedia.org", "adobe.com", "dropbox.com",
    "zoom.us", "teams.live.com", "wa.me", "whatsapp.com", "bit.ly", "tinyurl.com", "rebrand.ly", "goo.su",
    "qrc.sh", "qrc-ai.com", "crsend.com", "mailgun.org", "mailgun.net", "iphmx.com", "cisco.com", "itau.cl",
    "secure-web.cisco.com",
}

# Hosting con subdominios por cliente: se bloquea el host exacto, nunca el dominio padre.
SPECIFIC_SUFFIXES = ("cloudapp.azure.com", "host.secureserver.net", "edgeone.dev", "b-cdn.net", "vps.ovh.net",
                     "vps.ovh.us", "vps.ovh.ca", "web.app", "pages.dev", "workers.dev", "blob.core.windows.net",
                     "sharepoint.com", "appspot.com")

# Prefijos IPv4 de grandes proveedores de correo/nube: no se bloquean por sí solos.
SHARED_IP_PREFIXES = ("209.85.", "74.125.", "142.250.", "216.239.", "172.217.", "64.233.", "40.93.", "40.107.",
                      "52.101.", "104.47.", "54.240.", "149.72.", "159.183.", "168.245.", "198.2.", "192.174.")

FILE_EXTENSIONS = {"pdf", "php", "html", "htm", "svg", "xhtml", "js", "vbs", "zip", "png", "jpg", "jpeg", "gif",
                   "exe", "docx", "xlsx", "pptx", "txt", "json", "xml", "asp", "aspx", "ics", "eml", "msg", "bin",
                   "css", "tmp", "rev", "doc", "xls", "ppt", "csv", "dll", "lnk", "iso", "rar", "7z", "wsf", "hta"}

MONITOR_HINT = re.compile(r"solo (para )?(vigil|monitor|b[uú]squeda)|solo vigilancia|opcional|monitoreo|"
                          r"monitorizar|vigilar|no bloquear por s[ií] sola", re.IGNORECASE)

RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne"}


def registrable(host: str) -> str:
    host = (host or "").lower().strip(".")
    if RE_IPV4.fullmatch(host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def is_private_ip(value: str) -> bool:
    try:
        a, b = (int(x) for x in value.split(".")[:2])
    except ValueError:
        return True
    return a in (0, 10, 127) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254)


def classify(value: str) -> str | None:
    value = (value or "").strip()
    if RE_SHA256.fullmatch(value):
        return "sha256"
    if RE_IPV4.fullmatch(value):
        return "ip"
    if re.match(r"^https?://", value, re.IGNORECASE):
        return "url"
    if "@" in value and " " not in value:
        return "email"
    if RE_DOMAIN.fullmatch(value) and value.rsplit(".", 1)[-1].lower() not in FILE_EXTENSIONS:
        return "domain"
    return None


def host_shape(host: str) -> str:
    """Forma del host con partes variables sustituidas: 223.215.109.208.host.x.net -> #.#.#.#.host.x.net."""
    host = (host or "").lower()
    out = []
    for label in host.split("."):
        if label.isdigit():
            out.append("#")
        elif re.fullmatch(r"[a-f0-9]{6,}", label) and re.search(r"\d", label):
            out.append("H")
        else:
            out.append(re.sub(r"[a-f0-9]{6,}$", "H", label) if re.search(r"-[a-f0-9]{6,}$", label) else label)
    return ".".join(out)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _looks_like_email_b64(segment: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9+/_=-]{12,}", segment):
        return False
    try:
        padded = segment.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        return "@" in base64.b64decode(padded).decode("utf-8", "ignore")
    except Exception:
        return False


def sanitize_url(url: str) -> tuple[str, bool]:
    """Quita query/fragmento y rutas que contienen el correo de la víctima. Devuelve (url, se_modificó)."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url, False
    path = parts.path
    segments = [s for s in path.split("/") if s]
    changed = bool(parts.query or parts.fragment)
    if any(_looks_like_email_b64(s) or "@" in s for s in segments):
        cut = next(i for i, s in enumerate(segments) if _looks_like_email_b64(s) or "@" in s)
        path = "/" + "/".join(segments[:cut]) + ("/" if segments[:cut] else "")
        changed = True
    return urlunsplit((parts.scheme, parts.netloc, path, "", "")), changed


_TYPE_ALIASES = {"url": "url", "url_pattern": "url", "domain": "domain", "host": "domain", "hostname": "domain",
                 "ip": "ip", "ipv4": "ip", "sha256": "sha256", "hash": "sha256", "email": "email",
                 "sender": "email", "message_id": "message_id"}
_DICT_KEYS = {"domains": "domain", "domain": "domain", "hosts": "domain", "urls": "url", "url": "url", "ips": "ip",
              "ip": "ip", "hashes": "sha256", "sha256": "sha256", "emails": "email", "email": "email"}


def parse_section(section) -> tuple[list[dict], int]:
    """Convierte un bloque de IOC en [{type,value,context}] y cuenta las entradas omitidas."""
    entries, skipped = [], 0

    def add(kind, value, context=""):
        nonlocal skipped
        if not isinstance(value, str) or not value.strip():
            skipped += 1
            return
        value = value.strip()
        declared = _TYPE_ALIASES.get(kind.lower()) if isinstance(kind, str) else None
        if isinstance(kind, str) and declared is None:
            skipped += 1          # tipo declarado que no es un IOC bloqueable (asunto, texto, etc.)
            return
        if declared == "message_id":
            entries.append({"type": "message_id", "value": value, "context": context})
            return
        if "<" in value or "%" in value:
            skipped += 1          # patrones con marcadores, no valores concretos
            return
        actual = classify(value)
        if actual is None:
            skipped += 1
            return
        entries.append({"type": actual, "value": value, "context": context})

    if isinstance(section, list):
        for item in section:
            if isinstance(item, dict):
                add(item.get("type"), item.get("value"), str(item.get("context") or item.get("note") or ""))
            elif isinstance(item, str):
                token = item.strip().split()[0] if item.strip() else ""
                add(None, token, item[len(token):].strip(" ()"))
            else:
                skipped += 1
    elif isinstance(section, dict):
        for key, values in section.items():
            kind = _DICT_KEYS.get(key.lower())
            if kind and isinstance(values, list):
                for v in values:
                    add(kind, v if isinstance(v, str) else (v or {}).get("value"))
            elif kind and isinstance(values, str):
                add(kind, values)
    return entries, skipped


def findings_iocs(findings: dict) -> list[dict]:
    """IOC de un findings.json con su sección ('bloquear' o 'monitorear')."""
    out = []
    for key, section_name in (("iocs_for_blocking", "bloquear"), ("iocs_for_monitoring", "monitorear")):
        entries, _ = parse_section((findings or {}).get(key))
        for entry in entries:
            out.append({**entry, "section": section_name})
    return out
