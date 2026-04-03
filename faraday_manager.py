#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════╗
║   Faraday CVE Manager  —  powered by faraday-cli internals  ║
║   Richiede: pip install faraday-cli rich                    ║
╚══════════════════════════════════════════════════════════════╝

Architettura:
  • faraday_cli.api.FaradayApi   → tutte le operazioni CRUD native
  • faraday-cli (subprocess)     → tool report, executive report, tool run
  • Raw requests (fallback/ext)  → import JSON/CSV custom, bulk ops

Auth condivisa con faraday-cli (~/.faraday/cli.ini) — un unico login.
"""

__version__ = "2.8.0"

FARADAY_LOGO = r"""
    ______                     __               _________
   / ____/___ __________ _____/ /___ ___  __   / ____/ (_)
  / /_  / __ `/ ___/ __ `/ __  / __ `/ / / /  / /   / / /
 / __/ / /_/ / /  / /_/ / /_/ / /_/ / /_/ /  / /___/ / /
/_/    \__,_/_/   \__,_/\__,_/\__,_/\__, /   \____/_/_/
                                    /____/
"""

import json
import csv
import sys
import os
import subprocess
import argparse
import configparser
import urllib3
from pathlib import Path
from typing import Optional, List, Dict, Tuple

# ─── Dipendenze ──────────────────────────────────────────────────────────────

def _require(pkg, install_hint):
    try:
        return __import__(pkg)
    except ImportError:
        print(f"[ERR] Manca {pkg}. Installa con: {install_hint}")
        sys.exit(1)

_require("requests", "pip install requests")
_require("faraday_cli", "pip install faraday-cli")
_require("rich", "pip install rich")

import requests
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.prompt import Confirm
from rich import box

try:
    from faraday_cli.api_client.faraday_api import FaradayApi
except ImportError:
    try:
        from faraday_cli.api import FaradayApi
    except ImportError:
        FaradayApi = None

try:
    from faraday_cli.config import active_config as _cli_config
except ImportError:
    _cli_config = None

HAS_CLI_API = FaradayApi is not None

FARADAY_CLI_CONFIG_LEGACY = Path.home() / ".faraday" / "cli.ini"
FARADAY_CLI_CONFIG_YAML = Path.home() / ".faraday-cli.yml"
CLIENTS_CONFIG = Path.home() / ".faraday" / "clients.json"
DEFAULT_URL = "http://localhost:5985"

CLIENT_PRESETS: Dict[str, Dict[str, str]] = {
    "local": {
        "url": "http://localhost:5985",
        "user": "faraday",
    },
    # "client1": {
    #     "url": "https://faraday.client1.example.com",
    #     "user": "admin",
    # },
}

console = Console()


def _load_client_presets() -> Dict[str, Dict[str, str]]:
    """Carica preset da CLIENT_PRESETS + ~/.faraday/clients.json (se esiste)."""
    presets = dict(CLIENT_PRESETS)
    if CLIENTS_CONFIG.exists():
        try:
            custom = json.loads(CLIENTS_CONFIG.read_text())
            presets.update(custom)
        except (json.JSONDecodeError, OSError) as e:
            warn(f"Errore lettura {CLIENTS_CONFIG}: {e}")
    return presets

# ─── Helpers ─────────────────────────────────────────────────────────────────

def ok(msg):   console.print(f"[bold green]✓[/bold green] {msg}")
def err(msg):  console.print(f"[bold red]✗[/bold red] {msg}")
def info(msg): console.print(f"[bold cyan]ℹ[/bold cyan] {msg}")
def warn(msg): console.print(f"[bold yellow]⚠[/bold yellow] {msg}")

SEV_STYLE = {
    "critical": "bold red", "high": "red",
    "medium": "yellow", "low": "green",
    "info": "cyan", "informational": "cyan", "unclassified": "dim",
}

def sev_fmt(s):
    style = SEV_STYLE.get((s or "").lower(), "white")
    return f"[{style}]{s}[/{style}]"

def print_table(title, columns, rows, box_style=box.SIMPLE_HEAD):
    t = Table(title=title, box=box_style, show_header=True, header_style="bold cyan")
    for col in columns:
        t.add_column(col)
    for row in rows:
        t.add_row(*[str(x) for x in row])
    console.print(t)


# ─── FaradayManager: wrapper unificato ───────────────────────────────────────

class FaradayManager:
    """
    Usa faraday_cli.api.FaradayApi come client principale.
    Le funzioni non disponibili nell'API interna vengono implementate
    via raw requests usando lo stesso token/cookie.
    """

    def __init__(self):
        self.api: Optional[FaradayApi] = None
        self._session: Optional[requests.Session] = None
        self._base_url: str = DEFAULT_URL

    # ── Bootstrap ────────────────────────────────────────────────────────────

    @classmethod
    def from_config(cls) -> "FaradayManager":
        """Carica config condivisa con faraday-cli (YAML v2+ o INI legacy)."""
        m = cls()
        url, token, ssl = None, None, False

        if HAS_CLI_API and _cli_config and _cli_config.config_exists():
            url = (_cli_config.faraday_url or DEFAULT_URL).rstrip("/")
            token = _cli_config.token
            ssl = bool(_cli_config.ignore_ssl)
        elif FARADAY_CLI_CONFIG_LEGACY.exists():
            cfg = configparser.ConfigParser()
            cfg.read(FARADAY_CLI_CONFIG_LEGACY)
            url = cfg.get("SETTINGS", "faraday_url", fallback=DEFAULT_URL).rstrip("/")
            token = cfg.get("SETTINGS", "token", fallback=None)
            ssl = cfg.getboolean("SETTINGS", "ignore_ssl", fallback=False)
        else:
            err("Non autenticato. Esegui prima: [bold]faraday-cli auth[/bold]")
            sys.exit(1)

        if not token:
            err("Token non trovato. Esegui: [bold]faraday-cli auth[/bold]")
            sys.exit(1)

        if ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        m._base_url = url
        if HAS_CLI_API:
            m.api = FaradayApi(url=url, ignore_ssl=ssl, token=token)
        m._session = requests.Session()
        m._session.headers.update({
            "Authorization": f"Token {token}",
            "Content-Type": "application/json",
        })
        if ssl:
            m._session.verify = False
        return m

    def _url(self, path: str) -> str:
        return f"{self._base_url}/{path.lstrip('/')}"

    def _r(self, method: str, path: str, **kwargs):
        """Raw request con error handling."""
        try:
            r = self._session.request(method, self._url(path), **kwargs)
        except requests.ConnectionError:
            err(f"Connessione rifiutata: {self._base_url}")
            err("Verifica che Faraday sia in esecuzione e l'URL sia corretto.")
            sys.exit(1)
        except requests.Timeout:
            err(f"Timeout nella connessione a {self._base_url}")
            sys.exit(1)
        try:
            r.raise_for_status()
        except requests.HTTPError:
            if r.status_code == 401:
                err("Sessione scaduta o token non valido. Esegui: [bold]faraday-cli auth[/bold]")
            elif r.status_code == 404:
                err(f"Risorsa non trovata: {method} {path}")
            else:
                err(f"HTTP {r.status_code}: {r.text[:300]}")
            raise
        return r

    # ── Workspaces (via faraday_cli.api) ────────────────────────────────────

    def list_workspaces(self) -> List[Dict]:
        data = self._r("GET", "/_api/v3/ws").json()
        if isinstance(data, dict):
            return data.get("rows", [])
        return data

    def create_workspace(self, name: str, description: str = "") -> Dict:
        payload = {"name": name, "description": description,
                   "type": "Workspace", "public": False}
        return self._r("POST", "/_api/v3/ws", json=payload).json()

    def delete_workspace(self, name: str) -> bool:
        r = self._session.delete(self._url(f"/_api/v3/ws/{name}"))
        return r.status_code in (200, 204)

    def workspace_stats(self, name: str) -> Dict:
        return self._r("GET", f"/_api/v3/ws/{name}").json()

    # ── Hosts ─────────────────────────────────────────────────────────────────

    def list_hosts(self, ws: str) -> List[Dict]:
        r = self._r("GET", f"/_api/v3/ws/{ws}/hosts")
        data = r.json()
        if isinstance(data, dict):
            return data.get("rows", [])
        return data

    def create_host(self, ws: str, ip: str, hostnames: List[str] = None,
                    os_name: str = "", description: str = "") -> Dict:
        payload = {
            "ip": ip,
            "description": description or "",
            "hostnames": hostnames or [],
            "os": os_name,
            "mac": "00:00:00:00:00:00",
            "owned": False,
        }
        return self._r("POST", f"/_api/v3/ws/{ws}/hosts", json=payload).json()

    def get_or_create_host(self, ws: str, ip: str,
                            os_name: str = "", description: str = "") -> int:
        """Ritorna host_id, crea l'host se non esiste."""
        hosts = self.list_hosts(ws)
        for h in hosts:
            val = h.get("value", h) if isinstance(h, dict) else {}
            if val.get("ip") == ip:
                return val.get("id") or val.get("_id")
        host = self.create_host(ws, ip=ip, os_name=os_name, description=description)
        if isinstance(host, list):
            host = host[0]
        return host.get("id") or host.get("_id")

    def delete_host(self, ws: str, host_id: int) -> bool:
        r = self._session.delete(self._url(f"/_api/v3/ws/{ws}/hosts/{host_id}"))
        return r.status_code in (200, 204)

    # ── Vulnerabilities ─────────────────────────────────────────────────────

    def list_vulns(self, ws: str, severity: str = None, status: str = None,
                   confirmed: bool = None, limit: int = 200,
                   advanced_filters: str = None) -> List[Dict]:
        params = {"page_size": limit}
        if severity: params["severity"] = severity
        if status:   params["status"]   = status
        data = self._r("GET", f"/_api/v3/ws/{ws}/vulns",
                        params=params).json()
        if isinstance(data, dict):
            return data.get("vulnerabilities", data.get("rows", []))
        return data

    def _vuln_payload(self, host_id: int, name: str,
                      description: str = "", severity: str = "medium",
                      cve: str = None, refs: List[str] = None,
                      resolution: str = "", data: str = "",
                      status: str = "opened", confirmed: bool = True,
                      cwe: str = "", policyviolations: List[str] = None,
                      tags: List[str] = None,
                      impact: Dict = None,
                      easeofresolution: str = "",
                      custom_fields: Dict = None,
                      tool: str = "",
                      cvss2: Dict = None,
                      cvss3: Dict = None,
                      cvss4: Dict = None) -> Dict:
        raw_refs = list(refs or [])
        formatted_refs = []
        for r in raw_refs:
            if isinstance(r, dict):
                formatted_refs.append(r)
            elif isinstance(r, str) and r.strip():
                formatted_refs.append({"name": r.strip(), "type": "other"})

        cwe_list = []
        if cwe:
            cwe_list = [cwe] if isinstance(cwe, str) else list(cwe)

        cve_list = []
        if cve:
            cve_list = [cve] if isinstance(cve, str) else [x for x in cve if x]

        default_impact = {"accountability": False, "availability": False,
                          "confidentiality": False, "integrity": False}
        payload = {
            "name": name,
            "desc": description or name,
            "description": description or name,
            "severity": severity,
            "status": status,
            "confirmed": confirmed,
            "refs": formatted_refs,
            "resolution": resolution,
            "data": data,
            "cwe": cwe_list,
            "cve": cve_list,
            "policyviolations": policyviolations or [],
            "impact": impact or default_impact,
            "parent": host_id,
            "parent_type": "Host",
            "type": "Vulnerability",
            "owned": False,
            "owner": "",
            "_attachments": {},
            "tags": tags or [],
        }
        if easeofresolution:
            payload["easeofresolution"] = easeofresolution
        if custom_fields:
            payload["custom_fields"] = custom_fields
        if tool and str(tool).strip():
            payload["tool"] = str(tool).strip()
        for key, block in (("cvss2", cvss2), ("cvss3", cvss3), ("cvss4", cvss4)):
            if block and isinstance(block, dict) and (
                block.get("vector_string") or block.get("base_score") is not None
            ):
                payload[key] = block
        return payload

    def create_vuln(self, ws: str, host_id: int, name: str,
                    description: str = "", severity: str = "medium",
                    cve: str = None, refs: List[str] = None,
                    resolution: str = "", data: str = "",
                    status: str = "opened", confirmed: bool = True,
                    cwe: str = "", policyviolations: List[str] = None,
                    tags: List[str] = None,
                    impact: Dict = None,
                    easeofresolution: str = "",
                    custom_fields: Dict = None,
                    tool: str = "",
                    cvss2: Dict = None,
                    cvss3: Dict = None,
                    cvss4: Dict = None) -> Dict:
        payload = self._vuln_payload(
            host_id, name, description, severity, cve, refs, resolution, data,
            status, confirmed, cwe, policyviolations, tags, impact,
            easeofresolution, custom_fields, tool,
            cvss2, cvss3, cvss4,
        )
        return self._r("POST", f"/_api/v3/ws/{ws}/vulns", json=payload).json()

    def _post_vuln_create(self, ws: str, payload: Dict,
                          skip_duplicate: bool) -> Tuple[str, Dict]:
        """
        POST vulnerabilità. Ritorna ("created", body) oppure ("existing", body)
        se skip_duplicate e Faraday risponde 409 (duplicato su stesso host).
        """
        r = self._session.post(self._url(f"/_api/v3/ws/{ws}/vulns"), json=payload)
        if r.status_code in (200, 201):
            return "created", r.json()
        if skip_duplicate and r.status_code == 409:
            try:
                body = r.json()
            except Exception:
                err(f"HTTP 409: {r.text[:300]}")
                raise requests.HTTPError(response=r) from None
            obj = body.get("object", body)
            if not isinstance(obj, dict):
                obj = {}
            return "existing", obj
        try:
            r.raise_for_status()
        except requests.HTTPError:
            if r.status_code == 401:
                err("Sessione scaduta o token non valido. Esegui: [bold]faraday-cli auth[/bold]")
            elif r.status_code == 404:
                err(f"Risorsa non trovata: POST .../vulns")
            else:
                err(f"HTTP {r.status_code}: {r.text[:300]}")
            raise

    def update_vuln(self, ws: str, vuln_id: int, **fields) -> Dict:
        current = self._r("GET", f"/_api/v3/ws/{ws}/vulns/{vuln_id}").json()
        current.update(fields)
        return self._r("PUT", f"/_api/v3/ws/{ws}/vulns/{vuln_id}",
                        json=current).json()

    def delete_vuln(self, ws: str, vuln_id: int) -> bool:
        r = self._session.delete(self._url(f"/_api/v3/ws/{ws}/vulns/{vuln_id}"))
        return r.status_code in (200, 204)

    def add_evidence(self, ws: str, vuln_id: int, image_path: str):
        """Aggiunge screenshot/evidence a una vuln — delega a faraday-cli."""
        _run_cli(["vuln", "add-evidence", "-id", str(vuln_id), "-w", ws, image_path])

    def count_vulns(self, ws: str) -> Dict:
        r = self._session.get(self._url(f"/_api/v3/ws/{ws}/vulns/count"))
        return r.json() if r.status_code == 200 else {}

    def vuln_stats(self, ws: str, stat_type: str = "severity") -> None:
        """Delega stats a faraday-cli (ha output già formattato)."""
        _run_cli(["stats", "--type", stat_type, "-w", ws])

    # ── Tool report / run (subprocess → faraday-cli) ─────────────────────────

    def tool_report(self, ws: str, report_path: str,
                    plugin_id: str = None,
                    vuln_tag: str = None, host_tag: str = None,
                    min_severity: str = None, max_severity: str = None) -> None:
        """Import output di scanner (Nmap, Nessus, OpenVAS, Burp…) via faraday-cli."""
        cmd = ["tool", "report", report_path, "-w", ws]
        if plugin_id:    cmd += ["--plugin-id", plugin_id]
        if vuln_tag:     cmd += ["--vuln-tag", vuln_tag]
        if host_tag:     cmd += ["--host-tag", host_tag]
        if min_severity: cmd += ["--min-severity", min_severity]
        if max_severity: cmd += ["--max-severity", max_severity]
        _run_cli(cmd)

    def tool_run(self, ws: str, command: str,
                 vuln_tag: str = None, min_severity: str = None) -> None:
        """Esegue un tool e invia i risultati a Faraday."""
        cmd = ["tool", "run", command, "-w", ws]
        if vuln_tag:     cmd += ["--vuln-tag", vuln_tag]
        if min_severity: cmd += ["--min-severity", min_severity]
        _run_cli(cmd)

    # ── Executive Report (subprocess → faraday-cli) ──────────────────────────

    def create_executive_report(self, ws: str, template: str,
                                 title: str, summary: str = "",
                                 enterprise: str = "",
                                 destination: str = None,
                                 ignore_info: bool = True) -> None:
        cmd = ["executive_report", "create",
               "-w", ws,
               "-t", template,
               "--title", title,
               "--summary", summary,
               "--enterprise", enterprise or ""]
        if destination: cmd += ["-d", destination]
        if ignore_info: cmd.append("--ignore-info")
        _run_cli(cmd)

    def list_report_templates(self, ws: str) -> None:
        _run_cli(["executive_report", "list-templates", "-w", ws, "-p"])

    # ── Import JSON / CSV (funzione custom — non in faraday-cli) ─────────────

    def import_file(self, ws: str, filepath: str,
                     auto_create_hosts: bool = True,
                     default_tag: str = None,
                     skip_duplicate: bool = True) -> Dict:
        path = Path(filepath)
        if not path.exists():
            err(f"File non trovato: {filepath}")
            sys.exit(1)
        ext = path.suffix.lower()
        info(f"Import [bold]{path.name}[/bold] → workspace [bold]{ws}[/bold]")

        if ext == ".json":
            raw = json.loads(path.read_text())
            items = raw.get("cves", raw) if isinstance(raw, dict) else raw
        elif ext == ".csv":
            items = _parse_csv(path)
        else:
            err("Formato non supportato. Usa .json o .csv")
            sys.exit(1)

        return self._bulk_import(ws, items, auto_create_hosts, default_tag,
                                 skip_duplicate=skip_duplicate)

    def _bulk_import(self, ws: str, items: List[Dict],
                     auto_create_hosts: bool, tag: str = None,
                     skip_duplicate: bool = True) -> Dict:
        results = {"created": 0, "duplicates": 0, "skipped": 0, "errors": [], "ids": []}
        host_cache: Dict[str, int] = {}

        with Progress(SpinnerColumn(), TextColumn("[bold cyan]{task.description}"),
                      BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      console=console) as progress:
            task = progress.add_task("Import CVE in corso…", total=len(items))

            for idx, item in enumerate(items):
                try:
                    ip = item.get("host_ip", "127.0.0.1")
                    if ip not in host_cache:
                        if auto_create_hosts:
                            host_cache[ip] = self.get_or_create_host(
                                ws, ip=ip,
                                os_name=item.get("host_os", ""),
                                description=item.get("host_description", ""),
                            )
                        else:
                            raise ValueError(f"Host {ip} non trovato (auto-create disabilitato)")

                    custom = {}
                    for cf in ("epss_score", "epss_percentile",
                               "kev_exploited", "kev_due_date", "kev_action",
                               "technology", "published_date"):
                        val = item.get(cf)
                        if val is not None:
                            custom[cf] = str(val)

                    payload = self._vuln_payload(
                        host_id=host_cache[ip],
                        name=item.get("name") or item.get("cve", "Unnamed"),
                        description=item.get("description", ""),
                        severity=item.get("severity", "medium").lower(),
                        cve=item.get("cve"),
                        refs=item.get("refs", []),
                        resolution=item.get("resolution", ""),
                        data=item.get("data", ""),
                        status=item.get("status", "opened"),
                        confirmed=bool(item.get("confirmed", True)),
                        cwe=item.get("cwe", ""),
                        policyviolations=item.get("policyviolations", []),
                        tags=[tag] if tag else item.get("tags", []),
                        impact=item.get("impact"),
                        easeofresolution=item.get("easeofresolution", ""),
                        custom_fields=custom or None,
                        tool=item.get("tool", ""),
                        cvss2=item.get("cvss2"),
                        cvss3=item.get("cvss3"),
                        cvss4=item.get("cvss4"),
                    )
                    kind, vuln = self._post_vuln_create(
                        ws, payload, skip_duplicate=skip_duplicate)
                    vid = vuln.get("id") or vuln.get("_id")
                    results["ids"].append(vid)
                    if kind == "created":
                        results["created"] += 1
                    else:
                        results["duplicates"] += 1
                except Exception as e:
                    results["errors"].append(f"[{idx}] {item.get('name','?')} → {e}")
                    results["skipped"] += 1
                progress.advance(task)

        return results

    # ── Export (custom) ───────────────────────────────────────────────────────

    def export_json(self, ws: str, filepath: str, severity: str = None) -> int:
        vulns = self.list_vulns(ws, severity=severity, limit=4000)
        out = {"workspace": ws, "exported_count": len(vulns), "vulnerabilities": vulns}
        Path(filepath).write_text(json.dumps(out, indent=2, default=str))
        return len(vulns)

    # ── Bulk delete (custom) ──────────────────────────────────────────────────

    def bulk_delete_vulns(self, ws: str, severity: str = None,
                           status: str = None, dry_run: bool = False) -> int:
        vulns = self.list_vulns(ws, severity=severity, status=status, limit=4000)
        if not vulns:
            warn("Nessuna vulnerabilità corrisponde al filtro.")
            return 0
        warn(f"[bold]{len(vulns)}[/bold] vulnerabilità selezionate per la cancellazione.")
        if dry_run:
            info("Dry-run: nessuna cancellazione eseguita.")
            return len(vulns)
        deleted = 0
        for v in vulns:
            val = v.get("value", v)
            vid = val.get("id") or val.get("_id")
            if self.delete_vuln(ws, vid):
                deleted += 1
        return deleted

    # ── Dashboard ─────────────────────────────────────────────────────────────

    def dashboard(self) -> None:
        """Delega il dashboard a faraday-cli."""
        _run_cli(["workspace", "dashboard"])


# ─── Utility ─────────────────────────────────────────────────────────────────

def _run_cli(args: List[str]) -> int:
    """Esegue faraday-cli in command mode (subprocess). Ritorna exit code."""
    cmd = ["faraday-cli"] + args
    info(f"→ {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, text=True)
    except FileNotFoundError:
        err("faraday-cli non trovato. Installa con: [bold]pip install faraday-cli[/bold]")
        return 1
    if result.returncode != 0:
        err(f"faraday-cli ha restituito exit code {result.returncode}")
    return result.returncode


def _parse_csv(path: Path) -> List[Dict]:
    items = []
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            items.append({
                "name":             row.get("name", ""),
                "cve":              row.get("cve", ""),
                "severity":         row.get("severity", "medium").lower(),
                "description":      row.get("description", ""),
                "host_ip":          row.get("host_ip", "127.0.0.1"),
                "host_os":          row.get("host_os", ""),
                "host_description": row.get("host_description", ""),
                "resolution":       row.get("resolution", ""),
                "data":             row.get("data", ""),
                "status":           row.get("status", "opened"),
                "confirmed":        row.get("confirmed", "true").lower() == "true",
                "cwe":              row.get("cwe", ""),
                "refs":             [r.strip() for r in row.get("refs","").split(";") if r.strip()],
                "policyviolations": [v.strip() for v in row.get("policyviolations","").split(";") if v.strip()],
                "tags":             [t.strip() for t in row.get("tags","").split(";") if t.strip()],
            })
    return items


def _get_manager() -> FaradayManager:
    return FaradayManager.from_config()


# ─── CLI Commands ─────────────────────────────────────────────────────────────

def cmd_auth(args):
    """Wrapper per faraday-cli auth con supporto preset client."""
    console.print(f"[bold cyan]{FARADAY_LOGO}[/bold cyan]", highlight=False)
    console.print(f"[dim]Faraday CVE Manager v{__version__}[/dim]\n")

    if args.list_clients:
        presets = _load_client_presets()
        rows = []
        for name, cfg in sorted(presets.items()):
            rows.append([name, cfg.get("url", ""), cfg.get("user", "")])
        print_table("Client preset disponibili", ["Client", "URL", "User"], rows)
        info(f"Personalizza in [bold]{CLIENTS_CONFIG}[/bold]")
        return

    presets = _load_client_presets()
    url = args.url
    user = args.user

    client_key = None
    if args.local:
        client_key = "local"
    elif args.client:
        client_key = args.client

    if client_key:
        if client_key not in presets:
            err(f"Client [bold]{client_key}[/bold] non trovato nei preset.")
            info(f"Disponibili: {', '.join(sorted(presets))}")
            info(f"Aggiungi in [bold]{CLIENTS_CONFIG}[/bold]")
            sys.exit(1)
        p = presets[client_key]
        url = url or p.get("url")
        user = user or p.get("user")
        info(f"Preset [bold]{client_key}[/bold] → {url} (user: {user})")

    cmd = ["faraday-cli", "auth"]
    if url:  cmd += ["-f", url]
    if user: cmd += ["-u", user]
    subprocess.run(cmd)


def cmd_status(args):
    subprocess.run(["faraday-cli", "status"])


def cmd_dashboard(args):
    _get_manager().dashboard()


def cmd_ws_list(args):
    m = _get_manager()
    ws_list = m.list_workspaces()
    rows = []
    for ws in ws_list:
        val = ws.get("value", ws)
        stats = val.get("stats", {})
        rows.append([val.get("name","?"), val.get("description",""),
                     str(stats.get("total_vulns","?")),
                     str(stats.get("hosts","?")),
                     "✓" if val.get("active") else "✗"])
    print_table("Workspaces", ["Name","Description","Vulns","Hosts","Active"], rows)


def cmd_ws_create(args):
    m = _get_manager()
    m.create_workspace(args.name, description=args.description or "")
    ok(f"Workspace [bold]{args.name}[/bold] creato.")


def cmd_ws_delete(args):
    m = _get_manager()
    if not args.yes and not Confirm.ask(f"[red]Eliminare workspace '{args.name}'?[/red]"):
        return
    if m.delete_workspace(args.name):
        ok(f"Workspace {args.name} eliminato.")
    else:
        err("Eliminazione fallita.")


def cmd_hosts_list(args):
    m = _get_manager()
    hosts = m.list_hosts(args.workspace)
    rows = []
    for h in hosts:
        val = h.get("value", h)
        rows.append([str(val.get("id","?")), val.get("ip","?"),
                     val.get("os",""), str(val.get("vulns",val.get("vuln_count","?")))])
    print_table(f"Hosts [{args.workspace}]", ["ID","IP","OS","Vulns"], rows)


def cmd_hosts_create(args):
    m = _get_manager()
    hnames = args.hostnames.split(",") if args.hostnames else []
    host = m.create_host(args.workspace, ip=args.ip, hostnames=hnames,
                          os_name=args.os or "", description=args.description or "")
    if isinstance(host, list): host = host[0]
    ok(f"Host [bold]{args.ip}[/bold] creato (id={host.get('id')})")


def cmd_hosts_delete(args):
    m = _get_manager()
    if not args.yes and not Confirm.ask(f"[red]Eliminare host {args.host_id}?[/red]"):
        return
    if m.delete_host(args.workspace, args.host_id):
        ok(f"Host {args.host_id} eliminato.")


def cmd_vulns_list(args):
    m = _get_manager()
    vulns = m.list_vulns(args.workspace, severity=args.severity,
                          status=args.status, confirmed=args.confirmed,
                          limit=args.limit or 200)
    rows = []
    for v in vulns:
        val = v.get("value", v)
        refs = ", ".join((val.get("refs") or [])[:2])
        rows.append([str(val.get("id","?")),
                     (val.get("name","?") or "")[:50],
                     sev_fmt(val.get("severity","?")),
                     val.get("status","?"),
                     refs[:55]])
    print_table(f"Vulnerabilità [{args.workspace}]",
                ["ID","Name","Severity","Status","Refs"], rows)
    info(f"Totale mostrate: {len(vulns)}")


def cmd_vulns_create(args):
    m = _get_manager()
    refs = [r.strip() for r in args.refs.split(",")] if args.refs else []
    tags = [t.strip() for t in args.tags.split(",")] if args.tags else []
    vuln = m.create_vuln(
        ws=args.workspace, host_id=args.host_id,
        name=args.name, description=args.description or "",
        severity=args.severity or "medium", cve=args.cve,
        refs=refs, resolution=args.resolution or "",
        status=args.status or "opened", cwe=args.cwe or "",
        tags=tags,
    )
    ok(f"Vuln [bold]{args.name}[/bold] creata (id={vuln.get('id')})")


def cmd_vulns_update(args):
    m = _get_manager()
    fields = {}
    if args.severity:   fields["severity"]   = args.severity
    if args.status:     fields["status"]      = args.status
    if args.name:       fields["name"]        = args.name
    if args.resolution: fields["resolution"]  = args.resolution
    if args.confirmed is not None: fields["confirmed"] = args.confirmed
    m.update_vuln(args.workspace, args.vuln_id, **fields)
    ok(f"Vuln {args.vuln_id} aggiornata.")


def cmd_vulns_delete(args):
    m = _get_manager()
    if not args.yes and not Confirm.ask(f"[red]Eliminare vuln {args.vuln_id}?[/red]"):
        return
    if m.delete_vuln(args.workspace, args.vuln_id):
        ok(f"Vuln {args.vuln_id} eliminata.")


def cmd_vulns_bulk_delete(args):
    m = _get_manager()
    if args.dry_run:
        count = m.bulk_delete_vulns(args.workspace, severity=args.severity,
                                      status=args.status, dry_run=True)
        return
    if not args.yes:
        vulns = m.list_vulns(args.workspace, severity=args.severity,
                              status=args.status, limit=4000)
        if not vulns:
            warn("Nessuna vulnerabilità corrisponde al filtro.")
            return
        if not Confirm.ask(
            f"[red]Eliminare [bold]{len(vulns)}[/bold] vulnerabilità"
            f" (severity={args.severity or 'tutte'}, status={args.status or 'tutti'})?[/red]"
        ):
            info("Operazione annullata.")
            return
    count = m.bulk_delete_vulns(args.workspace, severity=args.severity,
                                  status=args.status, dry_run=False)
    ok(f"Eliminate {count} vulnerabilità.")


def cmd_vulns_evidence(args):
    m = _get_manager()
    m.add_evidence(args.workspace, args.vuln_id, args.image)
    ok("Evidence caricata.")


def cmd_vulns_stats(args):
    m = _get_manager()
    m.vuln_stats(args.workspace, stat_type=args.type or "severity")


def cmd_import(args):
    import time
    m = _get_manager()
    t0 = time.monotonic()
    results = m.import_file(
        args.workspace, args.file,
        auto_create_hosts=not args.no_auto_hosts,
        default_tag=args.tag,
        skip_duplicate=not args.fail_on_duplicate,
    )
    elapsed = time.monotonic() - t0
    dup = results.get("duplicates", 0)
    console.print(Panel(
        f"[bold green]✓ Creati:[/bold green]  {results['created']}\n"
        + (f"[bold cyan]↺ Già presenti:[/bold cyan] {dup}\n" if dup else "")
        + f"[bold yellow]⚠ Saltati:[/bold yellow] {results['skipped']}\n"
        + (f"[red]✗ Errori:[/red]  {len(results['errors'])}\n" if results["errors"] else "")
        + f"[dim]Tempo: {elapsed:.1f}s[/dim]",
        title="[bold]Risultato Import[/bold]",
    ))
    for e in results["errors"][:20]:
        console.print(f"  • {e}", style="red")
    if len(results["errors"]) > 20:
        warn(f"… e altri {len(results['errors']) - 20} errori (usa DEBUG=1 per dettagli).")


def cmd_export(args):
    m = _get_manager()
    out = args.output or f"{args.workspace}_export.json"
    n = m.export_json(args.workspace, out, severity=args.severity)
    ok(f"Esportate [bold]{n}[/bold] vulnerabilità → [bold]{out}[/bold]")


def cmd_tool_report(args):
    m = _get_manager()
    m.tool_report(args.workspace, args.report_path,
                   plugin_id=args.plugin_id,
                   vuln_tag=args.vuln_tag, host_tag=args.host_tag,
                   min_severity=args.min_severity, max_severity=args.max_severity)


def cmd_tool_run(args):
    m = _get_manager()
    m.tool_run(args.workspace, args.command,
                vuln_tag=args.vuln_tag, min_severity=args.min_severity)


def cmd_exec_report(args):
    m = _get_manager()
    m.create_executive_report(
        ws=args.workspace, template=args.template,
        title=args.title, summary=args.summary or "",
        enterprise=args.enterprise or "",
        destination=args.output, ignore_info=not args.include_info,
    )


def cmd_exec_templates(args):
    m = _get_manager()
    m.list_report_templates(args.workspace)


def cmd_sample_data(args):
    SAMPLE = [
        {"name":"Apache Log4Shell RCE","cve":"CVE-2021-44228","severity":"critical","description":"JNDI lookup RCE in Apache Log4j2. CVSS 10.0","host_ip":"192.168.1.10","host_os":"Linux","resolution":"Upgrade Log4j ≥ 2.15.0","refs":["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],"cwe":"CWE-917","status":"opened","confirmed":True},
        {"name":"Spring4Shell RCE","cve":"CVE-2022-22965","severity":"critical","description":"Spring Framework RCE via Data Binding JDK 9+","host_ip":"192.168.1.10","host_os":"Linux","resolution":"Upgrade Spring ≥ 5.3.18","refs":["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"],"cwe":"CWE-94","status":"opened","confirmed":True},
        {"name":"OpenSSL Heartbleed","cve":"CVE-2014-0160","severity":"high","description":"Memory leak via TLS heartbeat","host_ip":"192.168.1.20","host_os":"Linux","resolution":"Upgrade OpenSSL ≥ 1.0.1g","refs":["https://nvd.nist.gov/vuln/detail/CVE-2014-0160"],"cwe":"CWE-125","status":"opened","confirmed":True},
        {"name":"EternalBlue SMB RCE","cve":"CVE-2017-0144","severity":"critical","description":"SMBv1 WannaCry vector","host_ip":"192.168.1.30","host_os":"Windows","resolution":"Apply MS17-010, disable SMBv1","refs":["https://nvd.nist.gov/vuln/detail/CVE-2017-0144"],"cwe":"CWE-119","status":"opened","confirmed":True},
        {"name":"Zerologon Domain Takeover","cve":"CVE-2020-1472","severity":"critical","description":"Netlogon LPE → full AD takeover","host_ip":"192.168.1.5","host_os":"Windows Server","resolution":"Apply Aug 2020 Security Update","refs":["https://nvd.nist.gov/vuln/detail/CVE-2020-1472"],"cwe":"CWE-330","status":"opened","confirmed":True},
        {"name":"Sudo Baron Samedit","cve":"CVE-2021-3156","severity":"high","description":"Heap overflow in sudo → root","host_ip":"192.168.1.40","host_os":"Linux","resolution":"Upgrade sudo ≥ 1.9.5p2","refs":["https://nvd.nist.gov/vuln/detail/CVE-2021-3156"],"cwe":"CWE-122","status":"opened","confirmed":True},
        {"name":"ProxyLogon Exchange RCE","cve":"CVE-2021-26855","severity":"critical","description":"SSRF in Exchange pre-auth","host_ip":"192.168.1.50","host_os":"Windows Server","resolution":"Apply KB5000871","refs":["https://nvd.nist.gov/vuln/detail/CVE-2021-26855"],"cwe":"CWE-918","status":"opened","confirmed":True},
        {"name":"Dirty COW LPE","cve":"CVE-2016-5195","severity":"high","description":"Linux kernel race condition","host_ip":"192.168.1.40","host_os":"Linux","resolution":"Update kernel ≥ 4.8.3","refs":["https://nvd.nist.gov/vuln/detail/CVE-2016-5195"],"cwe":"CWE-362","status":"opened","confirmed":True},
        {"name":"Shellshock CGI RCE","cve":"CVE-2014-6271","severity":"critical","description":"Bash env injection via CGI","host_ip":"192.168.1.20","host_os":"Linux","resolution":"Update Bash","refs":["https://nvd.nist.gov/vuln/detail/CVE-2014-6271"],"cwe":"CWE-78","status":"opened","confirmed":True},
        {"name":"Citrix ADC Path Traversal","cve":"CVE-2019-19781","severity":"critical","description":"Unauthenticated RCE via path traversal","host_ip":"192.168.1.60","host_os":"Citrix ADC","resolution":"Apply CTX267027","refs":["https://nvd.nist.gov/vuln/detail/CVE-2019-19781"],"cwe":"CWE-22","status":"opened","confirmed":False},
    ]
    fmt = (args.format or "json").lower()
    out = args.output or f"sample_cves.{fmt}"
    if fmt == "json":
        Path(out).write_text(json.dumps({"cves": SAMPLE}, indent=2))
    elif fmt == "csv":
        fields = ["name","cve","severity","description","host_ip","host_os",
                  "resolution","refs","cwe","status","confirmed","data","tags","policyviolations"]
        with open(out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for item in SAMPLE:
                w.writerow({**{k:"" for k in fields}, **item,
                             "refs": ";".join(item.get("refs",[])),
                             "tags": ";".join(item.get("tags",[])),
                             "policyviolations": ""})
    ok(f"Sample {fmt.upper()} salvato: [bold]{out}[/bold] ({len(SAMPLE)} CVE)")


# ─── Argument Parser ──────────────────────────────────────────────────────────

def build_parser():
    p = argparse.ArgumentParser(
        prog="faraday_manager",
        description="Faraday CVE Manager — powered by faraday-cli",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
esempi rapidi:
  %(prog)s auth --local                          # localhost, user faraday
  %(prog)s auth --client client1                  # preset client1
  %(prog)s auth --list-clients                    # mostra preset disponibili
  %(prog)s workspace create pentest_2026
  %(prog)s import pentest_2026 -f sample_cves.json
  %(prog)s vuln list pentest_2026 --severity critical
  %(prog)s vuln bulk-delete pentest_2026 --severity low -y
  %(prog)s export pentest_2026 -o backup.json

variabili ambiente:
  DEBUG=1    mostra traceback completo in caso di errore
        """
    )
    p.add_argument("--version", action="version",
                   version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    # auth / status / dashboard
    pa = sub.add_parser("auth", help="Autentica con Faraday (delega a faraday-cli)")
    pa_group = pa.add_mutually_exclusive_group()
    pa_group.add_argument("--local", action="store_true",
                          help="Usa localhost:5985 con user faraday")
    pa_group.add_argument("--client", "-c", metavar="NAME",
                          help="Usa preset client (es: client1)")
    pa.add_argument("--url", "-f", help="URL Faraday (override preset)")
    pa.add_argument("--user", "-u", help="Username (override preset)")
    pa.add_argument("--list-clients", action="store_true", dest="list_clients",
                    help="Mostra i client preset disponibili")
    pa.set_defaults(func=cmd_auth)

    ps = sub.add_parser("status", help="Mostra stato sessione corrente")
    ps.set_defaults(func=cmd_status)

    pd = sub.add_parser("dashboard", help="Dashboard workspace (faraday-cli)")
    pd.set_defaults(func=cmd_dashboard)

    # workspace
    pws = sub.add_parser("workspace", help="Gestione workspace")
    ws_sub = pws.add_subparsers(dest="ws_cmd", required=True)
    ws_sub.add_parser("list",   help="Lista workspace").set_defaults(func=cmd_ws_list)
    pw_c = ws_sub.add_parser("create"); pw_c.add_argument("name")
    pw_c.add_argument("--description","-d","--desc",default=""); pw_c.set_defaults(func=cmd_ws_create)
    pw_d = ws_sub.add_parser("delete"); pw_d.add_argument("name")
    pw_d.add_argument("--yes","-y",action="store_true"); pw_d.set_defaults(func=cmd_ws_delete)
    ws_sub.add_parser("dashboard").set_defaults(func=cmd_dashboard)

    # hosts
    phs = sub.add_parser("host", help="Gestione host")
    h_sub = phs.add_subparsers(dest="h_cmd", required=True)
    ph_l = h_sub.add_parser("list"); ph_l.add_argument("workspace"); ph_l.set_defaults(func=cmd_hosts_list)
    ph_c = h_sub.add_parser("create"); ph_c.add_argument("workspace")
    ph_c.add_argument("--ip",required=True); ph_c.add_argument("--os",default="")
    ph_c.add_argument("--hostnames",default=""); ph_c.add_argument("--description","-d",default="")
    ph_c.set_defaults(func=cmd_hosts_create)
    ph_d = h_sub.add_parser("delete"); ph_d.add_argument("workspace")
    ph_d.add_argument("--host-id",type=int,required=True,dest="host_id")
    ph_d.add_argument("--yes","-y",action="store_true"); ph_d.set_defaults(func=cmd_hosts_delete)

    # vulns
    pvs = sub.add_parser("vuln", help="Gestione vulnerabilità")
    v_sub = pvs.add_subparsers(dest="v_cmd", required=True)

    pv_l = v_sub.add_parser("list"); pv_l.add_argument("workspace")
    pv_l.add_argument("--severity",choices=["critical","high","medium","low","info","unclassified"])
    pv_l.add_argument("--status",choices=["opened","closed","re-opened","risk-accepted"])
    pv_l.add_argument("--confirmed",action="store_true",default=None)
    pv_l.add_argument("--limit",type=int,default=200)
    pv_l.set_defaults(func=cmd_vulns_list)

    pv_c = v_sub.add_parser("create"); pv_c.add_argument("workspace")
    pv_c.add_argument("--host-id",type=int,required=True,dest="host_id")
    pv_c.add_argument("--name",required=True); pv_c.add_argument("--cve",default=None)
    pv_c.add_argument("--severity",default="medium"); pv_c.add_argument("--description","-d",default="")
    pv_c.add_argument("--resolution",default=""); pv_c.add_argument("--refs",default="")
    pv_c.add_argument("--status",default="opened"); pv_c.add_argument("--cwe",default="")
    pv_c.add_argument("--tags",default="")
    pv_c.set_defaults(func=cmd_vulns_create)

    pv_u = v_sub.add_parser("update"); pv_u.add_argument("workspace")
    pv_u.add_argument("--vuln-id",type=int,required=True,dest="vuln_id")
    pv_u.add_argument("--name"); pv_u.add_argument("--severity")
    pv_u.add_argument("--status"); pv_u.add_argument("--resolution")
    pv_u.add_argument("--confirmed",type=lambda x: x.lower()=="true",default=None)
    pv_u.set_defaults(func=cmd_vulns_update)

    pv_d = v_sub.add_parser("delete"); pv_d.add_argument("workspace")
    pv_d.add_argument("--vuln-id",type=int,required=True,dest="vuln_id")
    pv_d.add_argument("--yes","-y",action="store_true"); pv_d.set_defaults(func=cmd_vulns_delete)

    pv_bd = v_sub.add_parser("bulk-delete"); pv_bd.add_argument("workspace")
    pv_bd.add_argument("--severity"); pv_bd.add_argument("--status")
    pv_bd.add_argument("--yes","-y",action="store_true")
    pv_bd.add_argument("--dry-run",action="store_true"); pv_bd.set_defaults(func=cmd_vulns_bulk_delete)

    pv_ev = v_sub.add_parser("evidence"); pv_ev.add_argument("workspace")
    pv_ev.add_argument("--vuln-id",type=int,required=True,dest="vuln_id")
    pv_ev.add_argument("--image",required=True); pv_ev.set_defaults(func=cmd_vulns_evidence)

    pv_st = v_sub.add_parser("stats"); pv_st.add_argument("workspace")
    pv_st.add_argument("--type",choices=["severity","vulns","date"],default="severity")
    pv_st.set_defaults(func=cmd_vulns_stats)

    # tool
    ptool = sub.add_parser("tool", help="Import da tool scanner (via faraday-cli)")
    t_sub = ptool.add_subparsers(dest="t_cmd", required=True)
    pt_r = t_sub.add_parser("report"); pt_r.add_argument("workspace")
    pt_r.add_argument("report_path"); pt_r.add_argument("--plugin-id",dest="plugin_id",default=None)
    pt_r.add_argument("--vuln-tag",dest="vuln_tag",default=None); pt_r.add_argument("--host-tag",dest="host_tag",default=None)
    pt_r.add_argument("--min-severity",dest="min_severity",default=None); pt_r.add_argument("--max-severity",dest="max_severity",default=None)
    pt_r.set_defaults(func=cmd_tool_report)

    pt_run = t_sub.add_parser("run"); pt_run.add_argument("workspace"); pt_run.add_argument("command")
    pt_run.add_argument("--vuln-tag",dest="vuln_tag",default=None); pt_run.add_argument("--min-severity",dest="min_severity",default=None)
    pt_run.set_defaults(func=cmd_tool_run)

    # import (JSON/CSV custom)
    pimp = sub.add_parser("import", help="Import CVE da JSON/CSV custom")
    pimp.add_argument("workspace"); pimp.add_argument("--file","-f",required=True)
    pimp.add_argument("--no-auto-hosts",action="store_true"); pimp.add_argument("--tag",default=None)
    pimp.add_argument("--fail-on-duplicate", action="store_true",
                       help="Errore su HTTP 409 (duplicato); default: ignora e conta come già presente")
    pimp.set_defaults(func=cmd_import)

    # export
    pexp = sub.add_parser("export", help="Export vulnerabilità in JSON")
    pexp.add_argument("workspace"); pexp.add_argument("--output","-o",default=None)
    pexp.add_argument("--severity",default=None); pexp.set_defaults(func=cmd_export)

    # report
    prep = sub.add_parser("report", help="Executive report (solo Faraday commercial)")
    r_sub = prep.add_subparsers(dest="r_cmd", required=True)
    pr_t = r_sub.add_parser("templates"); pr_t.add_argument("workspace"); pr_t.set_defaults(func=cmd_exec_templates)
    pr_c = r_sub.add_parser("create"); pr_c.add_argument("workspace")
    pr_c.add_argument("--template","-t",required=True); pr_c.add_argument("--title",required=True)
    pr_c.add_argument("--summary",default=""); pr_c.add_argument("--enterprise",default="")
    pr_c.add_argument("--output","-o",default=None); pr_c.add_argument("--include-info",action="store_true",dest="include_info")
    pr_c.set_defaults(func=cmd_exec_report)

    # sample-data
    psd = sub.add_parser("sample-data", help="Genera sample JSON/CSV (10 CVE reali)")
    psd.add_argument("--format","-f",choices=["json","csv"],default="json")
    psd.add_argument("--output","-o",default=None); psd.set_defaults(func=cmd_sample_data)

    return p


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = build_parser()
    args = parser.parse_args()

    if sys.stderr.isatty():
        console.print(Panel(
            f"[bold cyan]Faraday CVE Manager[/bold cyan] [dim]v{__version__}[/dim]",
            border_style="cyan", padding=(0, 2), expand=False,
        ))

    try:
        args.func(args)
    except KeyboardInterrupt:
        warn("\nInterrotto.")
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as e:
        err(f"Errore: {e}")
        if os.getenv("DEBUG"):
            raise
        sys.exit(1)


if __name__ == "__main__":
    main()
