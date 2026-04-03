#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔═══════════════════════════════════════════════════════════╗
║   Faraday CVE Enricher                                   ║
║   Converte il tuo DB CVE nel formato Faraday-ready       ║
║   con enrichment EPSS + CISA KEV + CVSS parsing          ║
╚═══════════════════════════════════════════════════════════╝

Uso:
  python enrich_cves.py -i my_db.json              # → my_db_enrich.json
  python enrich_cves.py -i my_db.json -o altro.json
  python enrich_cves.py -i my_db.json --no-epss

Quindi importa su Faraday:
  python faraday_manager.py import <workspace> -f enriched.json
"""

__version__ = "2.8.0"

import json
import re
import sys
import argparse
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    import requests
except ImportError:
    print("[ERR] pip install requests")
    sys.exit(1)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich import box
    console = Console()
    def ok(m):   console.print(f"[bold green]✓[/bold green] {m}")
    def err(m):  console.print(f"[bold red]✗[/bold red] {m}")
    def info(m): console.print(f"[bold cyan]ℹ[/bold cyan] {m}")
    def warn(m): console.print(f"[bold yellow]⚠[/bold yellow] {m}")
except ImportError:
    def ok(m):   print(f"[OK]   {m}")
    def err(m):  print(f"[ERR]  {m}")
    def info(m): print(f"[INFO] {m}")
    def warn(m): print(f"[WARN] {m}")
    console = None

# ─── API endpoints ───────────────────────────────────────────────────────────

EPSS_API     = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# ─── Lookup tables ───────────────────────────────────────────────────────────

SEVERITY_NORM = {
    "critical": "critical", "high": "high", "medium": "medium",
    "moderate": "medium", "low": "low", "info": "info",
    "informational": "info", "none": "info",
}

# easeofresolution (Faraday): derivato solo da CVSS Attack Complexity (AC).
#   AC:L → "simple"   AC:H → "difficult"   altro / assente → "moderate"
AC_TO_EASE = {"L": "simple", "H": "difficult"}
AV_NAMES = {"N": "network", "A": "adjacent-network", "L": "local", "P": "physical"}
PR_NAMES = {"N": "none", "L": "low", "H": "high"}
UI_NAMES = {"N": "none", "R": "required", "P": "passive", "A": "active"}
SCOPE_NAMES = {"U": "unchanged", "C": "changed"}

VIRTUAL_IP_PREFIX = "192.0.2"
SINGLE_VIRTUAL_IP = "0.0.0.0"


# ─── EPSS fetcher ────────────────────────────────────────────────────────────

def fetch_epss_bulk(cve_ids: List[str]) -> Dict[str, Dict]:
    """Batch EPSS lookup, 100 CVE per request."""
    result = {}
    batch_size = 100
    batches = [cve_ids[i:i+batch_size] for i in range(0, len(cve_ids), batch_size)]

    for i, batch in enumerate(batches):
        try:
            r = requests.get(EPSS_API, params={"cve": ",".join(batch)}, timeout=20)
            r.raise_for_status()
            for item in r.json().get("data", []):
                result[item["cve"]] = {
                    "epss":       round(float(item.get("epss", 0)), 6),
                    "percentile": round(float(item.get("percentile", 0)), 6),
                }
        except Exception as e:
            warn(f"EPSS batch {i+1} errore: {e}")
        if i < len(batches) - 1:
            time.sleep(0.5)

    return result


# ─── CISA KEV fetcher ────────────────────────────────────────────────────────

def fetch_cisa_kev() -> Dict[str, Dict]:
    """Scarica il catalogo CISA KEV e ritorna {CVE-ID: entry}."""
    try:
        r = requests.get(CISA_KEV_URL, timeout=20)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
        return {v["cveID"]: v for v in vulns}
    except Exception as e:
        warn(f"CISA KEV errore: {e}")
        return {}


# ─── CVSS extraction (metrics + alias comuni) ────────────────────────────────

def merge_cvss_metrics(item: Dict) -> Dict:
    """
    Unifica vector / score / severity da metrics e alias.

    Convenzione feed: il campo top-level ``cvss`` (numero) è sempre presente nel JSON
    sorgente ed è la fonte autorevole del base score — viene applicato per ultimo.
    """
    m: Dict = dict(item.get("metrics") or {})
    if m.get("vector_string") and not m.get("vectorString"):
        m["vectorString"] = m["vector_string"]
    if m.get("base_score") is not None and m.get("baseScore") is None:
        m["baseScore"] = m["base_score"]
    if m.get("base_severity") and not m.get("baseSeverity"):
        m["baseSeverity"] = m["base_severity"]

    for key in ("vectorString", "vector_string", "cvss_vector", "cvssVector"):
        v = item.get(key)
        if v and str(v).strip():
            m["vectorString"] = str(v).strip()
            break

    if item.get("baseScore") is not None:
        m["baseScore"] = item["baseScore"]
    if item.get("base_severity") and not m.get("baseSeverity"):
        m["baseSeverity"] = item["base_severity"]

    cv = item.get("cvss")
    if isinstance(cv, dict):
        vs = cv.get("vectorString") or cv.get("vector_string") or cv.get("vector")
        if vs:
            m["vectorString"] = str(vs).strip()
        if cv.get("baseScore") is not None:
            m["baseScore"] = cv["baseScore"]
        if cv.get("baseSeverity") or cv.get("base_severity"):
            m["baseSeverity"] = cv.get("baseSeverity") or cv.get("base_severity")

    if m.get("baseScore") is None and isinstance(item.get("cvssScore"), (int, float, str)):
        try:
            m["baseScore"] = float(item["cvssScore"])
        except (TypeError, ValueError):
            pass

    # Sempre per ultimo: ``cvss`` scalare nel record (convenzione: sempre presente).
    if cv is not None and not isinstance(cv, (dict, list)):
        try:
            m["baseScore"] = float(cv)
        except (TypeError, ValueError):
            pass

    return m


def _cvss_vector_segments(vector_str: str) -> Dict[str, str]:
    """Estrae coppie chiave:valore; salta solo il prefisso CVSS:x.y iniziale."""
    parts: Dict[str, str] = {}
    if not vector_str:
        return parts
    segs = vector_str.strip().split("/")
    if segs and segs[0].upper().startswith("CVSS:"):
        segs = segs[1:]
    for segment in segs:
        if ":" in segment:
            k, v = segment.split(":", 1)
            parts[k] = v
    return parts


def _infer_cvss_version(vector_str: str) -> str:
    v = (vector_str or "").strip()
    if not v:
        return ""
    if v.startswith("CVSS:4"):
        return "4.0"
    if v.startswith("CVSS:3.1"):
        return "3.1"
    if v.startswith("CVSS:3.0"):
        return "3.0"
    if v.startswith("CVSS:3"):
        return "3.x"
    if v.startswith("CVSS:2"):
        return "2.0"
    # Forma compatta NVD CVSS v2 (es. AV:N/AC:L/Au:S/C:C/I:C/A:C)
    if re.match(r"^AV:[NALP]", v, re.I):
        return "2.0"
    return ""


AU_TO_PRIV = {"N": "none", "S": "low", "M": "high"}


# ─── CVSS vector parser ──────────────────────────────────────────────────────

def parse_cvss_vector(vector_str: str) -> Dict:
    """Parsifica il CVSS vectorString per impact, easeofresolution e campo data."""
    out = {
        "cvss_version": "",
        "attack_vector": "",
        "attack_complexity": "",
        "privileges_required": "",
        "user_interaction": "",
        "scope": "",
        "easeofresolution": "moderate",
        "impact": {
            "confidentiality": False,
            "integrity": False,
            "availability": False,
            "accountability": False,
        },
        "is_network_exploitable": False,
    }

    if not vector_str or not str(vector_str).strip():
        return out

    vector_str = str(vector_str).strip()
    ver = _infer_cvss_version(vector_str)
    out["cvss_version"] = ver
    parts = _cvss_vector_segments(vector_str)

    if ver == "2.0":
        av = parts.get("AV", "")
        ac = parts.get("AC", "")
        au = parts.get("Au", "")
        out["attack_vector"] = AV_NAMES.get(av, av)
        out["attack_complexity"] = "low" if ac == "L" else ("high" if ac == "H" else "")
        out["easeofresolution"] = AC_TO_EASE.get(ac, "moderate")
        out["privileges_required"] = AU_TO_PRIV.get(au, (au or "").lower())
        out["user_interaction"] = ""
        out["scope"] = ""
        out["is_network_exploitable"] = (av == "N")

        def impact_v2(x):
            return x in ("P", "C")

        c_val = parts.get("C", "N")
        i_val = parts.get("I", "N")
        a_val = parts.get("A", "N")
        out["impact"] = {
            "confidentiality": impact_v2(c_val),
            "integrity":       impact_v2(i_val),
            "availability":    impact_v2(a_val),
            "accountability":  False,
        }
        return out

    av = parts.get("AV", "")
    ac = parts.get("AC", "")
    pr = parts.get("PR", "")
    ui = parts.get("UI", "")
    sc = parts.get("S", "")

    out["attack_vector"]        = AV_NAMES.get(av, av)
    out["attack_complexity"]    = "low" if ac == "L" else ("high" if ac == "H" else "")
    out["privileges_required"]  = PR_NAMES.get(pr, pr)
    out["user_interaction"]     = UI_NAMES.get(ui, ui)
    out["scope"]                = SCOPE_NAMES.get(sc, sc)
    out["easeofresolution"]     = AC_TO_EASE.get(ac, "moderate")
    out["is_network_exploitable"] = (av == "N")

    # impact: C/I/A (CVSS 3.x) o VC/VI/VA (CVSS 4). N → false, L o H → true.
    def impact_bool(v):
        return v in ("L", "H")

    c_val = parts.get("C", parts.get("VC", "N"))
    i_val = parts.get("I", parts.get("VI", "N"))
    a_val = parts.get("A", parts.get("VA", "N"))

    out["impact"] = {
        "confidentiality": impact_bool(c_val),
        "integrity":       impact_bool(i_val),
        "availability":    impact_bool(a_val),
        "accountability":  False,
    }

    if not ver and (av or ac):
        out["cvss_version"] = "3.x"

    return out


# ─── Field extractors ────────────────────────────────────────────────────────

def extract_cwe_code(cwe_str: str) -> str:
    if not cwe_str:
        return ""
    m = re.match(r"(CWE-\d+)", cwe_str.strip())
    return m.group(1) if m else cwe_str.strip()


def build_cwe_list(item: Dict) -> List[str]:
    """CWE code + category come lista unica per Faraday (es. ['CWE-427', 'path-traversal'])."""
    out = []
    code = extract_cwe_code(item.get("cwe", ""))
    if code:
        out.append(code)
    for cat in item.get("category", []):
        c = (cat or "").strip()
        if c and c not in out:
            out.append(c)
    return out


def norm_severity(sev: str) -> str:
    return SEVERITY_NORM.get((sev or "").lower(), "medium")


def strip_cve_from_title(title: str, cve_id: str) -> str:
    """Rimuove il prefisso CVE-… dal titolo, lasciando solo la descrizione."""
    t = (title or "").strip()
    if not t:
        return ""
    if cve_id:
        p = cve_id.strip()
        if t.lower().startswith(p.lower()):
            rest = t[len(p) :].lstrip(" \t-:–—")
            return rest.strip() if rest.strip() else t
    m = re.match(r"^CVE-\d{4}-\d+\s*[-–—:\s]+\s*(.+)$", t, re.I | re.DOTALL)
    if m:
        return m.group(1).strip()
    return t


def build_tool_field(item: Dict) -> str:
    """Faraday colonna TOOL: technology + spazio + product (primo disponibile)."""
    tech = (item.get("technology") or "").strip()
    prod = ""
    for key in ("product_display", "_product_display"):
        v = item.get(key)
        if v and str(v).strip():
            prod = str(v).strip()
            break
    if not prod:
        p = item.get("product")
        if isinstance(p, list) and p:
            prod = str(p[0]).strip()
        elif p:
            prod = str(p).strip()
    parts = [x for x in (tech, prod) if x]
    return " ".join(parts)


SCORE_TO_SEVERITY_V3 = [
    (9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"),
]

def _cvss_severity_label(score: float, version: str) -> str:
    """Derive baseSeverity from score (CVSS 3.x/4.0 scale)."""
    if score == 0.0:
        return "NONE"
    for threshold, label in SCORE_TO_SEVERITY_V3:
        if score >= threshold:
            return label
    return "LOW"


V4_UI_MAP = {"N": "N", "P": "R", "A": "R", "R": "R"}
V2_CIA_MAP = {"N": "N", "P": "L", "C": "H"}


def _synthetic_cvss31_from_v4(parts: Dict[str, str]) -> str:
    """Costruisce un vettore CVSS:3.1 sintetico dai componenti v4."""
    av = parts.get("AV", "N")
    ac = parts.get("AC", "L")
    pr = parts.get("PR", "N")
    ui = V4_UI_MAP.get(parts.get("UI", "N"), "N")
    c  = parts.get("VC", parts.get("C", "N"))
    i  = parts.get("VI", parts.get("I", "N"))
    a  = parts.get("VA", parts.get("A", "N"))
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:U/C:{c}/I:{i}/A:{a}"


def _synthetic_cvss31_from_v2(parts: Dict[str, str]) -> str:
    """Costruisce un vettore CVSS:3.1 sintetico dai componenti v2."""
    _AU_PR = {"N": "N", "S": "L", "M": "H"}
    av  = parts.get("AV", "N")
    ac  = parts.get("AC", "L")
    pr  = _AU_PR.get(parts.get("Au", "N"), "N")
    c   = V2_CIA_MAP.get(parts.get("C", "N"), "N")
    i   = V2_CIA_MAP.get(parts.get("I", "N"), "N")
    a   = V2_CIA_MAP.get(parts.get("A", "N"), "N")
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:N/S:U/C:{c}/I:{i}/A:{a}"


def build_faraday_cvss_blocks(item: Dict) -> Dict[str, Dict]:
    """
    Ritorna dict di blocchi CVSS per Faraday.

    Faraday richiede un vector_string valido CVSS 3.x nel blocco cvss3
    (usa ``cvss.CVSS3()`` per parsarlo). Senza vector, scarta tutto il blocco.

    Strategia:
      - Blocco nativo (cvss2/cvss3/cvss4) con il vector originale.
      - cvss3 SEMPRE con un vector CVSS:3.1 valido:
        - v3 nativo: usa il vector originale.
        - v4 / v2: costruisce un vettore CVSS:3.1 sintetico dai componenti.
    """
    m = merge_cvss_metrics(item)
    vector = (m.get("vectorString") or "").strip()
    score = m.get("baseScore")
    score_f = None
    if score is not None and score != "":
        try:
            score_f = float(score)
        except (TypeError, ValueError):
            pass
    if not vector and score_f is None:
        return {}

    sev = (m.get("baseSeverity") or "")
    if isinstance(sev, str):
        sev = sev.strip().upper()
    else:
        sev = ""

    if vector.startswith("CVSS:4"):
        native_key = "cvss4"
    elif vector.startswith("CVSS:3"):
        native_key = "cvss3"
    elif vector.startswith("CVSS:2") or vector.startswith("(") or re.match(r"^AV:[NALP]", vector, re.I):
        native_key = "cvss2"
    elif score_f is not None:
        native_key = "cvss3"
    elif vector:
        native_key = "cvss3"
    else:
        return {}

    if not sev and score_f is not None:
        sev = _cvss_severity_label(score_f, native_key)

    native_block: Dict = {}
    if vector:
        native_block["vector_string"] = vector
    if score_f is not None:
        native_block["base_score"] = score_f
    if sev:
        native_block["base_severity"] = sev

    result: Dict[str, Dict] = {native_key: native_block}

    if native_key == "cvss3":
        return result

    parts = _cvss_vector_segments(vector)
    if native_key == "cvss4":
        synth = _synthetic_cvss31_from_v4(parts)
    elif native_key == "cvss2":
        synth = _synthetic_cvss31_from_v2(parts)
    else:
        synth = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

    cvss3_block: Dict = {"vector_string": synth}
    if score_f is not None:
        cvss3_block["base_score"] = score_f
    if sev:
        cvss3_block["base_severity"] = sev
    result["cvss3"] = cvss3_block

    return result


def build_resolution(item: Dict) -> str:
    overview = item.get("solution_overview", "").strip()
    actions  = item.get("solution_actions", [])
    parts = []
    if overview:
        parts.append(overview)
    if actions:
        parts.append("\nRemediation steps:")
        parts.extend(f"  • {a}" for a in actions)
    return "\n".join(parts)


CVSS_FIELD_LABELS = {
    "AV": ("Attack Vector",        {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack Complexity",     {"L": "Low", "H": "High"}),
    "PR": ("Privileges Required",   {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User Interaction",      {"N": "None", "R": "Required", "P": "Passive", "A": "Active"}),
    "S":  ("Scope",                 {"U": "Unchanged", "C": "Changed"}),
    "C":  ("Confidentiality",       {"N": "None", "L": "Low", "H": "High"}),
    "I":  ("Integrity",             {"N": "None", "L": "Low", "H": "High"}),
    "A":  ("Availability",          {"N": "None", "L": "Low", "H": "High"}),
}

CVSS2_FIELD_LABELS = {
    "AV": CVSS_FIELD_LABELS["AV"],
    "AC": CVSS_FIELD_LABELS["AC"],
    "Au": ("Authentication", {"N": "None required", "S": "Single instance", "M": "Multiple instances"}),
    "C":  ("Confidentiality", {"N": "None", "P": "Partial", "C": "Complete"}),
    "I":  ("Integrity",       {"N": "None", "P": "Partial", "C": "Complete"}),
    "A":  ("Availability",    {"N": "None", "P": "Partial", "C": "Complete"}),
}

CVSS4_FIELD_LABELS = {
    **CVSS_FIELD_LABELS,
    "AT": ("Attack Requirements", {"N": "None", "P": "Present"}),
    "VC": ("Confidentiality (vulnerable)", {"N": "None", "L": "Low", "H": "High"}),
    "VI": ("Integrity (vulnerable)",       {"N": "None", "L": "Low", "H": "High"}),
    "VA": ("Availability (vulnerable)",    {"N": "None", "L": "Low", "H": "High"}),
    "SC": ("Confidentiality (subsequent)", {"N": "None", "L": "Low", "H": "High"}),
    "SI": ("Integrity (subsequent)",       {"N": "None", "L": "Low", "H": "High"}),
    "SA": ("Availability (subsequent)",    {"N": "None", "L": "Low", "H": "High"}),
    "U":  ("Safety", {}),
}


def _build_cvss_legend(vector: str) -> List[str]:
    """Tabella leggibile del CVSS vector per Technical Details."""
    if not vector:
        return []
    parts = _cvss_vector_segments(vector)
    legend = ["", "── Legenda CVSS Vector ──"]
    v = vector.strip()

    if v.startswith("CVSS:4"):
        order = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA", "U"]
        labels_map = CVSS4_FIELD_LABELS
    elif re.match(r"^AV:[NALP]", v, re.I) and not v.upper().startswith("CVSS:"):
        order = ["AV", "AC", "Au", "C", "I", "A"]
        labels_map = CVSS2_FIELD_LABELS
    else:
        order = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
        labels_map = CVSS_FIELD_LABELS

    seen = set()
    for field_key in order:
        val = parts.get(field_key)
        if val is None:
            continue
        seen.add(field_key)
        label, mapping = labels_map.get(field_key, (field_key, {}))
        desc = mapping.get(val, val)
        legend.append(f"  {field_key}:{val}  = {label}: {desc}")

    if v.startswith("CVSS:4"):
        for field_key in sorted(parts.keys()):
            if field_key in seen:
                continue
            val = parts[field_key]
            legend.append(f"  {field_key}:{val}")

    return legend


def build_data_field(item: Dict, epss: Dict, kev: Optional[Dict],
                     cvss: Dict = None, metrics: Optional[Dict] = None) -> str:
    """
    Campo `data` → Technical Details in Faraday.

    Ordine:
      1. FALSE POSITIVE (se flaggato)
      2. CVSS block (score, vector, dettagli)
      3. CWE (codice + categoria)
      4. EPSS
      5. CISA KEV
      6. Published
      7. Legenda CVSS Vector
    """
    m = metrics if metrics is not None else merge_cvss_metrics(item)
    vec = (m.get("vectorString") or "").strip()
    score_raw = m.get("baseScore")
    score_f = None
    if score_raw is not None and score_raw != "":
        try:
            score_f = float(score_raw)
        except (TypeError, ValueError):
            pass
    sev = m.get("baseSeverity") or ""
    if sev and not isinstance(sev, str):
        sev = str(sev)

    has_cvss_block = bool(vec or score_f is not None)

    lines = []

    fp = item.get("false_positive", False)
    if fp:
        lines.append("⚠ FALSE POSITIVE: flagged in source DB")
        lines.append("")

    # ── CVSS ──
    if has_cvss_block and cvss:
        ver_lbl = cvss.get("cvss_version") or _infer_cvss_version(vec) or "N/D"
        lines.append(f"── CVSS {ver_lbl} ──")
        if score_f is not None:
            lines.append(f"Base Score   : {score_f}" + (f" ({sev})" if sev else ""))
        elif score_raw is not None and str(score_raw).strip() != "":
            lines.append(f"Base Score   : {score_raw}" + (f" ({sev})" if sev else ""))
        if vec:
            lines.append(f"Vector       : {vec}")
        if cvss.get("attack_vector"):
            lines.append(f"Attack Vector: {cvss['attack_vector']}")
        if cvss.get("attack_complexity"):
            lines.append(f"Complexity   : {cvss['attack_complexity']}")
        if cvss.get("privileges_required"):
            lines.append(f"Privileges   : {cvss['privileges_required']}")
        if cvss.get("user_interaction"):
            lines.append(f"User Interact: {cvss['user_interaction']}")
        if cvss.get("scope"):
            lines.append(f"Scope        : {cvss['scope']}")
        imp = cvss.get("impact", {})
        ci = [k.upper()[0] for k in ("confidentiality", "integrity", "availability")
              if imp.get(k)]
        if ci:
            lines.append(f"Impact       : {'/'.join(ci)}")
        lines.append("")

    # ── CWE ──
    cwe_code = extract_cwe_code(item.get("cwe", ""))
    categories = [c.strip() for c in item.get("category", []) if c and c.strip()]
    if cwe_code or categories:
        cat_str = ", ".join(categories) if categories else ""
        if cwe_code and cat_str:
            lines.append(f"CWE          : {cwe_code} ({cat_str})")
        elif cwe_code:
            lines.append(f"CWE          : {cwe_code}")
        elif cat_str:
            lines.append(f"Category     : {cat_str}")

    # ── EPSS ──
    if epss:
        score_val = epss.get("epss", 0)
        pct       = epss.get("percentile", 0)
        stars     = "🔴" if score_val > 0.1 else ("🟡" if score_val > 0.01 else "🟢")
        lines.append(f"EPSS Score   : {score_val:.4f} ({pct:.1%} percentile) {stars}")
    else:
        lines.append("EPSS Score   : N/D")

    # ── CISA KEV ──
    if kev:
        lines.append(f"⛔ CISA KEV   : ACTIVELY EXPLOITED IN THE WILD")
        lines.append(f"KEV Due Date : {kev.get('dueDate', 'N/A')}")
        lines.append(f"KEV Action   : {kev.get('requiredAction', '')}")
        lines.append(f"KEV Vendor   : {kev.get('vendorProject', '')}")
        lines.append(f"KEV Product  : {kev.get('product', '')}")
    else:
        lines.append("CISA KEV     : N/D 🟢")

    # ── Published ──
    pub = item.get("published_date", "")
    if pub:
        lines.append(f"Published    : {pub}")

    # ── Legenda CVSS ──
    if vec:
        lines.extend(_build_cvss_legend(vec))

    return "\n".join(lines).strip()


def build_refs(item: Dict) -> List[str]:
    refs = list(item.get("references", []))
    cve_id = item.get("cve", "")
    if cve_id:
        nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        if nvd_url not in refs:
            refs.insert(0, nvd_url)
    return refs


def build_tags_from_source(item: Dict) -> List[str]:
    """
    Tag solo da sorgente: technology + product (product_display, _product_display, lista product).
    Normalizzazione: minuscolo, spazi → trattino, dedup nell'ordine technology → display → lista.
    """
    seen: set = set()
    out: List[str] = []

    def add_label(raw) -> None:
        if raw is None:
            return
        s = str(raw).strip()
        if not s:
            return
        t = " ".join(s.split()).lower().replace(" ", "-")
        if t not in seen:
            seen.add(t)
            out.append(t)

    add_label(item.get("technology"))

    pd = item.get("product_display")
    add_label(pd)

    p_alt = item.get("_product_display")
    if p_alt is not None and str(p_alt).strip() and str(p_alt).strip() != str(pd or "").strip():
        add_label(p_alt)

    prod = item.get("product")
    if isinstance(prod, list):
        for p in prod:
            add_label(p)
    elif prod is not None:
        add_label(prod)

    return out


# ─── Virtual host mapper ──────────────────────────────────────────────────────

class VirtualHostMapper:
    """
    Default: host singolo 0.0.0.0 per tutte le CVE.
    Con per_technology=True: IP RFC 5737 (192.0.2.x) per technology.
    """

    def __init__(self, per_technology: bool = False):
        self.per_technology = per_technology
        self._map: Dict[str, str] = {}
        self._counter = 1

    def get_ip(self, technology: str) -> str:
        if not self.per_technology:
            return SINGLE_VIRTUAL_IP
        key = technology.lower() if technology else "unknown"
        if key not in self._map:
            self._map[key] = f"{VIRTUAL_IP_PREFIX}.{self._counter}"
            self._counter += 1
        return self._map[key]

    def summary(self) -> Dict[str, str]:
        if not self.per_technology:
            return {"*": SINGLE_VIRTUAL_IP}
        return dict(self._map)


def default_enriched_output_path(input_path: str) -> str:
    """Es. test_faraday.json → test_faraday_enrich.json"""
    p = Path(input_path)
    return str(p.with_name(f"{p.stem}_enrich{p.suffix}"))


# ─── Main enrichment pipeline ─────────────────────────────────────────────────

def enrich(input_file: str, output_file: str,
           use_epss: bool = True, use_kev: bool = True,
           per_technology: bool = False) -> Dict:

    raw = json.loads(Path(input_file).read_text(encoding="utf-8"))

    if isinstance(raw, list):
        items = raw
    else:
        items = raw.get("vulnerabilities", raw.get("cves", []))

    if not items:
        err("Nessuna CVE trovata nel file di input.")
        sys.exit(1)

    info(f"Caricati [bold]{len(items)}[/bold] CVE da [bold]{input_file}[/bold]")

    cve_ids = [it["cve"] for it in items if it.get("cve")]

    epss_data: Dict[str, Dict] = {}
    kev_data:  Dict[str, Dict] = {}

    if use_epss and cve_ids:
        info(f"Fetching EPSS scores ({len(cve_ids)} CVE)…")
        epss_data = fetch_epss_bulk(cve_ids)
        ok(f"EPSS: {len(epss_data)} score ricevuti")

    if use_kev:
        info("Fetching CISA KEV catalog…")
        kev_data = fetch_cisa_kev()
        ok(f"CISA KEV: {len(kev_data)} CVE in catalogo")

    host_mapper = VirtualHostMapper(per_technology=per_technology)
    enriched = []
    stats = {"kev": 0, "high_epss": 0, "fp": 0}

    for item in items:
        cve_id  = item.get("cve", "")
        tech    = item.get("technology", "unknown")
        m_cvss  = merge_cvss_metrics(item)
        vector  = (m_cvss.get("vectorString") or "").strip()

        cvss   = parse_cvss_vector(vector)
        epss   = epss_data.get(cve_id, {})
        kev    = kev_data.get(cve_id)

        if kev:     stats["kev"] += 1
        if epss.get("epss", 0) > 0.1: stats["high_epss"] += 1
        if item.get("false_positive"): stats["fp"] += 1

        disp_name = strip_cve_from_title(item.get("title") or "", cve_id)
        if not disp_name.strip():
            disp_name = (item.get("description") or "").strip()[:240] or cve_id or "Unknown"

        cvss_blocks = build_faraday_cvss_blocks(item)
        tool_str = build_tool_field(item)

        entry = {
            # ── Core Faraday ─────────────────────────────────────────
            "name":             disp_name,
            "cve":              cve_id,
            "severity":         norm_severity(item.get("severity", "")),
            "description":      item.get("description", ""),
            "resolution":       build_resolution(item),
            "refs":             build_refs(item),
            "cwe":              build_cwe_list(item),
            "status":           "risk-accepted" if item.get("false_positive") else "opened",
            "confirmed":        not item.get("false_positive", False),
            "easeofresolution": cvss["easeofresolution"],
            "impact":           cvss["impact"],
            "policyviolations": [],
            "tags":             build_tags_from_source(item),
            "data":             build_data_field(item, epss, kev, cvss, m_cvss),
            "tool":             tool_str,

            # ── Host virtuale ────────────────────────────────────────
            "host_ip":          host_mapper.get_ip(tech),
            "host_os":          "",

            # ── Enrichment EPSS + KEV ────────────────────────────────
            "epss_score":       epss.get("epss"),
            "epss_percentile":  epss.get("percentile"),
            "kev_exploited":    bool(kev),
            "kev_due_date":     kev.get("dueDate")       if kev else None,
            "kev_action":       kev.get("requiredAction") if kev else None,

            # ── Metadata sorgente ────────────────────────────────────
            "technology":       tech,
            "published_date":   item.get("published_date", ""),
        }
        for ck, cb in cvss_blocks.items():
            entry[ck] = cb

        enriched.append(entry)

    virtual_hosts = host_mapper.summary()
    output = {
        "cves": enriched,
        "_meta": {
            "source_file":     str(input_file),
            "total_cves":      len(enriched),
            "kev_count":       stats["kev"],
            "high_epss":       stats["high_epss"],
            "false_positives": stats["fp"],
            "virtual_hosts":   virtual_hosts,
            "enrichment": {
                "epss":     use_epss and bool(epss_data),
                "cisa_kev": use_kev and bool(kev_data),
            },
        }
    }

    Path(output_file).write_text(
        json.dumps(output, indent=2, default=str),
        encoding="utf-8"
    )

    if console:
        t = Table(title="Enrichment Summary", box=box.SIMPLE_HEAD,
                  header_style="bold cyan")
        t.add_column("Metrica"); t.add_column("Valore", justify="right")
        t.add_row("CVE totali",         str(len(enriched)))
        t.add_row("EPSS fetchati",      str(len(epss_data)))
        t.add_row("CISA KEV matches",   f"[bold red]{stats['kev']}[/bold red]" if stats["kev"] else "0")
        t.add_row("High-EPSS (>10%)",   str(stats["high_epss"]))
        t.add_row("False positives",    str(stats["fp"]))
        t.add_row("Virtual hosts",      str(len(virtual_hosts)))
        for tech_name, ip in virtual_hosts.items():
            t.add_row(f"  [dim]{tech_name}[/dim]", f"[dim]{ip}[/dim]")
        console.print(t)

    ok(f"Output salvato: [bold]{output_file}[/bold]")
    return output


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(
        prog="enrich_cves",
        description="Faraday CVE Enricher — EPSS + CISA KEV + CVSS parsing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
esempi:
  %(prog)s -i my_db.json                    # scrive my_db_enrich.json
  %(prog)s -i my_db.json -o faraday_ready.json
  %(prog)s -i my_db.json --no-epss --per-technology
  python faraday_manager.py import <workspace> -f my_db_enrich.json
        """
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--input",  "-i", required=True,       help="File JSON sorgente")
    p.add_argument("--output", "-o", default=None,
                   help="File output (default: <nome>_enrich.<ext> accanto all'input)")
    p.add_argument("--no-epss",      action="store_true",  help="Salta fetch EPSS")
    p.add_argument("--no-kev",       action="store_true",  help="Salta fetch CISA KEV")
    p.add_argument("--per-technology", action="store_true",
                   help="Un host virtuale RFC 5737 per technology (default: 0.0.0.0 unico)")
    args = p.parse_args()

    out_path = args.output or default_enriched_output_path(args.input)

    enrich(
        input_file     = args.input,
        output_file    = out_path,
        use_epss       = not args.no_epss,
        use_kev        = not args.no_kev,
        per_technology = args.per_technology,
    )


if __name__ == "__main__":
    main()
