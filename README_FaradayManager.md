# Faraday CVE Manager — Documentazione Tecnica

> Tool CLI Python per l'import, la gestione e l'export di CVE su **Faraday Security Platform**.
> Combina le API interne di `faraday-cli` con funzionalità custom per l'import da database JSON/CSV.

---

## Indice

- [Architettura del tool](#architettura-del-tool)
- [Installazione e requisiti](#installazione-e-requisiti)
- [Autenticazione](#autenticazione)
- [Delega delle funzioni: faraday_manager vs faraday-cli](#delega-delle-funzioni)
- [Riferimento comandi](#riferimento-comandi)
- [Formato file di import](#formato-file-di-import)
- [Flusso di importazione JSON/CSV](#flusso-di-importazione-jsoncsv)
- [Variabili di ambiente e debug](#variabili-di-ambiente-e-debug)

---

## Architettura del tool

Lo script `faraday_manager.py` è strutturato su **tre livelli di esecuzione** in ordine di priorità:

```
┌─────────────────────────────────────────────────────────────┐
│                    faraday_manager.py                        │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Layer 1 — faraday_cli.api.FaradayApi (Python)       │   │
│  │  Workspace CRUD, Host CRUD, Vuln list/delete         │   │
│  │  Legge token da ~/.faraday/cli.ini                   │   │
│  └──────────────────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Layer 2 — Raw requests (Python)                     │   │
│  │  Vuln create (CVE/CWE/tags), Vuln update             │   │
│  │  Import JSON/CSV custom, Export, Bulk delete         │   │
│  │  Fallback quando FaradayApi non espone il metodo     │   │
│  └──────────────────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Layer 3 — faraday-cli subprocess                    │   │
│  │  tool report/run, executive_report, stats, dashboard │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

La classe `FaradayManager` è il punto di ingresso unificato. Il metodo `from_config()` legge
il token da `~/.faraday/cli.ini` (generato da `faraday-cli auth`), quindi sia lo script che
la CLI nativa condividono la stessa sessione autenticata — **un unico login per tutto**.

---

## Installazione e requisiti

```bash
pip install faraday-cli rich requests
```

| Pacchetto | Ruolo | Obbligatorio |
|---|---|---|
| `faraday-cli` | Engine API + plugin scanner | ✅ Sì |
| `rich` | Output colorato, tabelle, progress bar | ✅ Sì |
| `requests` | Chiamate HTTP raw per funzioni custom | ✅ Sì |

### Verifica installazione

```bash
faraday-cli --version
python -c "from faraday_cli.api import FaradayApi; print('OK')"
```

---

## Autenticazione

L'autenticazione è **centralizzata in `faraday-cli`** e il token viene salvato in
`~/.faraday/cli.ini`. `faraday_manager.py` legge questo file direttamente — non
serve un secondo login.

```bash
# Login una tantum (vale per faraday-cli E per faraday_manager.py)
faraday-cli auth -f http://localhost:5985 -u faraday -p changeme

# Oppure tramite lo script (delega a faraday-cli auth)
python faraday_manager.py auth --url http://localhost:5985 --user faraday

# Verifica sessione attiva
python faraday_manager.py status
faraday-cli status
```

Il file `~/.faraday/cli.ini` contiene:

```ini
[SETTINGS]
faraday_url = http://localhost:5985
token       = <jwt_token>
ignore_ssl  = False
```

---

## Delega delle funzioni

La tabella seguente descrive esattamente quale engine esegue ogni operazione,
con la motivazione della scelta.

### Autenticazione e sessione

| Operazione | Engine | Motivo |
|---|---|---|
| Login interattivo | `faraday-cli auth` (subprocess) | Gestisce MFA, SSL, validazione URL |
| Verifica sessione | `faraday-cli status` (subprocess) | Output già formattato |
| Lettura token | `~/.faraday/cli.ini` (configparser) | Condivisione sessione senza re-login |

### Workspace

| Operazione | Engine | Motivo |
|---|---|---|
| Lista workspace | `FaradayApi.get_workspaces()` | API interna nativa |
| Crea workspace | `FaradayApi.create_workspace()` | API interna nativa |
| Elimina workspace | `FaradayApi.delete_workspace()` | API interna nativa |
| Dashboard workspace | `faraday-cli workspace dashboard` | Output visuale CLI nativo |

### Host

| Operazione | Engine | Motivo |
|---|---|---|
| Lista host | `FaradayApi.get_hosts()` | API interna nativa |
| Crea host | `FaradayApi.create_hosts()` | API interna nativa |
| Elimina host | `FaradayApi.delete_host()` | API interna nativa |
| Auto-crea host (import) | `get_or_create_host()` custom | Logica cache IP→ID non in FaradayApi |

### Vulnerabilità

| Operazione | Engine | Motivo |
|---|---|---|
| Lista vuln | `FaradayApi.get_vulns()` | API interna con filtri severity/confirmed |
| Elimina singola vuln | `FaradayApi.delete_vuln()` | API interna nativa |
| **Crea vuln** (con CVE, CWE, tags, policy) | **Raw `requests` POST** | `FaradayApi` non espone campi CVE/CWE/policyviolations nella firma pubblica |
| **Aggiorna vuln** | **Raw `requests` PUT** | Richiede fetch+merge dello stato corrente |
| Bulk delete | Raw loop su `delete_vuln` | Logica filtro custom (severity + status) |
| Evidence/screenshot | `faraday-cli vuln add-evidence` | Gestisce multipart upload |
| Statistiche | `faraday-cli stats` | Output già strutturato per tipo |

### Import / Export

| Operazione | Engine | Motivo |
|---|---|---|
| **Import JSON custom** | **Raw `requests` — esclusivo** | `faraday-cli` non supporta formati custom |
| **Import CSV custom** | **Raw `requests` — esclusivo** | `faraday-cli` non supporta formati custom |
| Import Nmap / Nessus / OpenVAS / Burp / Metasploit | `faraday-cli tool report` | 80+ plugin scanner nativi |
| Esegui tool + import live | `faraday-cli tool run` | Pipe nativa con parser integrato |
| Export JSON | Raw `requests` GET | Necessita filtraggio lato client per severity |

### Report

| Operazione | Engine | Motivo |
|---|---|---|
| Lista template report | `faraday-cli executive_report list-templates` | Dipende dalla licenza Faraday |
| Genera report PDF/DOCX | `faraday-cli executive_report create` | Rendering lato server Faraday |

---

## Riferimento comandi

### Auth e sessione

```bash
python faraday_manager.py auth [--url URL] [--user USER]
python faraday_manager.py status
```

### Workspace

```bash
python faraday_manager.py workspace list
python faraday_manager.py workspace create <nome> [--description "testo"]
python faraday_manager.py workspace delete <nome> [--yes]
python faraday_manager.py workspace dashboard
```

### Host

```bash
python faraday_manager.py host list <workspace>
python faraday_manager.py host create <workspace> --ip <ip> [--os Linux] [--hostnames h1,h2]
python faraday_manager.py host delete <workspace> --host-id <id> [--yes]
```

### Vulnerabilità

```bash
# Visualizzazione e filtri
python faraday_manager.py vuln list <workspace>
python faraday_manager.py vuln list <workspace> --severity critical
python faraday_manager.py vuln list <workspace> --status opened --limit 500
python faraday_manager.py vuln list <workspace> --confirmed

# Creazione manuale
python faraday_manager.py vuln create <workspace> \
  --host-id <id> --name "Log4Shell" --cve CVE-2021-44228 \
  --severity critical --resolution "Upgrade Log4j" \
  --refs "https://nvd.nist.gov/..." --tags "imported,pentest" \
  --cwe CWE-917

# Aggiornamento
python faraday_manager.py vuln update <workspace> --vuln-id <id> --status closed
python faraday_manager.py vuln update <workspace> --vuln-id <id> --severity high --confirmed true

# Cancellazione
python faraday_manager.py vuln delete <workspace> --vuln-id <id> [--yes]
python faraday_manager.py vuln bulk-delete <workspace> --severity low [--yes]
python faraday_manager.py vuln bulk-delete <workspace> --status closed --dry-run

# Utility
python faraday_manager.py vuln stats <workspace> [--type severity|vulns|date]
python faraday_manager.py vuln evidence <workspace> --vuln-id <id> --image screenshot.png
```

### Import tool scanner (via faraday-cli)

```bash
# Importa output di scanner
python faraday_manager.py tool report <workspace> nmap_scan.xml
python faraday_manager.py tool report <workspace> openvas_report.xml --min-severity high
python faraday_manager.py tool report <workspace> burp_export.xml --vuln-tag "burp"

# Esegui tool e importa live
python faraday_manager.py tool run <workspace> "nmap -sV 192.168.1.0/24"
```

Scanner supportati da faraday-cli: Nmap, Nessus, OpenVAS, Burp Suite, Metasploit,
Nikto, Acunetix, Qualys, W3af, Zap, e altri 70+.

### Import DB CVE custom (funzione esclusiva)

```bash
# Genera sample data di test (10 CVE reali)
python faraday_manager.py sample-data --format json  # → sample_cves.json
python faraday_manager.py sample-data --format csv   # → sample_cves.csv
python faraday_manager.py sample-data --format json --output my_test.json

# Importa dal tuo database
python faraday_manager.py import <workspace> --file db_cve.json
python faraday_manager.py import <workspace> --file db_cve.csv --tag "Q1-2026"
python faraday_manager.py import <workspace> --file db_cve.json --no-auto-hosts
```

### Export

```bash
python faraday_manager.py export <workspace>
python faraday_manager.py export <workspace> --output backup.json
python faraday_manager.py export <workspace> --severity critical --output critical_only.json
```

### Report executive (solo Faraday commercial/Enterprise)

```bash
python faraday_manager.py report templates <workspace>
python faraday_manager.py report create <workspace> \
  --template "generic_default.html (generic) (PDF)" \
  --title "Pentest Q1 2026" \
  --summary "Analisi infrastruttura interna" \
  --output report_q1.pdf
```

---

## Formato file di import

### JSON

La chiave radice può essere `cves` (lista annidata) o direttamente un array JSON.

```json
{
  "cves": [
    {
      "name":             "Apache Log4Shell RCE",
      "cve":              "CVE-2021-44228",
      "severity":         "critical",
      "description":      "JNDI lookup RCE in Apache Log4j2. CVSS 10.0",
      "host_ip":          "192.168.1.10",
      "host_os":          "Linux",
      "host_description": "App server interno",
      "resolution":       "Upgrade Log4j ≥ 2.15.0. Imposta -Dlog4j2.formatMsgNoLookups=true",
      "refs":             ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
      "cwe":              "CWE-917",
      "status":           "opened",
      "confirmed":        true,
      "data":             "CVSS 10.0 — rilevato su porta 8080/tcp",
      "tags":             ["imported", "log4j"],
      "policyviolations": []
    }
  ]
}
```

### CSV

Il separatore di campo è la virgola `,`. I campi multi-valore (`refs`, `tags`,
`policyviolations`) usano il punto e virgola `;` come separatore interno.

```
name,cve,severity,description,host_ip,host_os,resolution,refs,cwe,status,confirmed,data,tags,policyviolations
Log4Shell,CVE-2021-44228,critical,JNDI RCE,192.168.1.10,Linux,Upgrade Log4j,https://nvd.nist.gov;https://logging.apache.org,CWE-917,opened,true,CVSS 10.0,imported;log4j,
```

### Campi supportati

| Campo | Tipo | Obbligatorio | Default | Note |
|---|---|---|---|---|
| `name` | string | ✅ | — | Nome della vuln (fallback su `cve` se assente) |
| `cve` | string | — | — | Es. `CVE-2021-44228` — aggiunto automaticamente a `refs` |
| `severity` | enum | — | `medium` | `critical`, `high`, `medium`, `low`, `info`, `unclassified` |
| `host_ip` | string | — | `127.0.0.1` | IP host target; se non esiste viene creato automaticamente |
| `host_os` | string | — | `""` | SO dell'host (usato solo in fase di creazione host) |
| `description` | string | — | `""` | Descrizione estesa della vuln |
| `resolution` | string | — | `""` | Remediation / fix raccomandato |
| `refs` | list/string | — | `[]` | URL riferimenti. CSV: separare con `;` |
| `cwe` | string | — | `""` | Es. `CWE-79` |
| `status` | enum | — | `opened` | `opened`, `closed`, `re-opened`, `risk-accepted` |
| `confirmed` | bool | — | `true` | Se la vuln è confermata |
| `data` | string | — | `""` | Note aggiuntive (output tool, CVSS score, ecc.) |
| `tags` | list/string | — | `[]` | Tag liberi. CSV: separare con `;` |
| `policyviolations` | list/string | — | `[]` | Policy violate. CSV: separare con `;` |

---

## Flusso di importazione JSON/CSV

Il metodo `_bulk_import()` di `FaradayManager` segue questa sequenza per ogni voce:

```
Per ogni CVE nel file:
│
├─ 1. Risolvi host_ip
│     ├─ Già in cache locale (IP → host_id)?  → usa ID cached
│     └─ Non in cache:
│           ├─ auto_create_hosts=True?
│           │     ├─ Host già in workspace?  → recupera ID esistente
│           │     └─ Non esiste?            → crea host (FaradayApi.create_hosts)
│           └─ auto_create_hosts=False?     → skip + errore
│
├─ 2. Crea vuln via raw POST /_api/v3/ws/<ws>/vulns/
│     con tutti i campi: name, desc, severity, refs (incluso CVE),
│     cwe, policyviolations, tags, resolution, data, status, confirmed
│
└─ 3. Registra risultato (created / skipped + errore)
```

La cache `IP → host_id` è locale alla singola esecuzione dell'import: evita
chiamate ridondanti all'API quando più CVE condividono lo stesso host.

---

## Variabili di ambiente e debug

```bash
# Abilita traceback completo su errore
DEBUG=1 python faraday_manager.py import pentest_2026 --file cves.json

# Dry-run bulk delete (mostra quante vuln verrebbero eliminate senza cancellare)
python faraday_manager.py vuln bulk-delete pentest_2026 --severity low --dry-run
```

Il file di configurazione faraday-cli si trova in:
```
~/.faraday/cli.ini
```

In caso di errore di autenticazione, cancella il file e ri-esegui `faraday-cli auth`.

