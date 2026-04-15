# Faraday CVE Manager — powered by faraday-cli

Script CLI che usa **`faraday_cli.api`** come engine principale e aggiunge
le funzionalità mancanti (import JSON/CSV, bulk ops) con chiamate raw.

---

## Installazione

```bash
pip install -r requirements.txt
```

Oppure manualmente:

```bash
pip install faraday-cli rich requests
```

Verifica versione:

```bash
python faraday_manager.py --version
```

---

## Auth — unico login condiviso con faraday-cli

```bash
# Autenticati una volta sola (salva token in ~/.faraday/cli.ini)
faraday-cli auth -f http://localhost:5985 -u faraday -p changeme

# Oppure tramite lo script
python faraday_manager.py auth --url http://localhost:5985 --user faraday

# Verifica sessione
python faraday_manager.py status
```

---

## Workflow tipico

```bash
# 1. Crea workspace
python faraday_manager.py workspace create pentest_2026

# 2. Genera sample CVE di test
python faraday_manager.py sample-data --format json   # → sample_cves.json
python faraday_manager.py sample-data --format csv    # → sample_cves.csv

# 3. ★ Import DB CVE custom (funzione esclusiva di questo script)
python faraday_manager.py import pentest_2026 --file sample_cves.json
python faraday_manager.py import pentest_2026 --file my_db.csv --tag "Q1-2026"

# 4. Import da tool scanner (delega a faraday-cli)
python faraday_manager.py tool report pentest_2026 nmap_scan.xml
python faraday_manager.py tool report pentest_2026 openvas.xml --min-severity high
python faraday_manager.py tool run   pentest_2026 "nmap -sV 192.168.1.0/24"

# 5. Review
python faraday_manager.py vuln list pentest_2026 --severity critical
python faraday_manager.py vuln stats pentest_2026

# 6. Gestione
python faraday_manager.py vuln update pentest_2026 --vuln-id 5 --status closed
python faraday_manager.py vuln bulk-delete pentest_2026 --severity low --dry-run
python faraday_manager.py vuln bulk-delete pentest_2026 --severity low --yes

# 7. Export / Report
python faraday_manager.py export pentest_2026 --output backup.json
python faraday_manager.py report templates pentest_2026
python faraday_manager.py report create pentest_2026 \
  --template "generic_default.html (generic) (PDF)" \
  --title "Pentest Q1 2026" --output report.pdf
```

---

## Workflow Enrichment + Import

Pipeline completa: DB CVE sorgente → enrichment → import su Faraday.

```bash
# 1. Arricchisci il JSON sorgente (EPSS + CISA KEV + CVSS parsing)
python enrich_cves.py -i my_db.json                  # → my_db_enrich.json
python enrich_cves.py -i my_db.json --per-technology  # un host per technology

# 2. Importa su Faraday
python faraday_manager.py import <workspace> -f my_db_enrich.json
```

### Mappatura campi → Faraday

| Colonna Faraday        | Campo JSON enriched         | Note                                        |
|------------------------|-----------------------------|---------------------------------------------|
| **Name**               | `name`                      | Solo descrizione, CVE-ID rimosso dal titolo  |
| **CVE**                | `cve`                       | Colonna nativa CVE-YYYY-NNNNN               |
| **Severity**           | `severity`                  | critical / high / medium / low / info        |
| **CWE**                | `cwe`                       | Lista: codice CWE + categorie sorgente       |
| **CVSS** (v2/v3/v4)   | `cvss2` / `cvss3` / `cvss4` | `vector_string`, `base_score`, `base_severity` |
| **Tool**               | `tool`                      | `technology + product`                       |
| **Description**        | `description`               | Testo descrittivo della vuln                 |
| **Resolution**         | `resolution`                | Overview + remediation steps                 |
| **Technical Details**  | `data`                      | CVSS breakdown + EPSS score + CISA KEV info  |
| **Status**             | `status`                    | `opened` / `risk-accepted`                   |
| **Confirmed**          | `confirmed`                 | `true` / `false`                             |
| **Tags**               | `tags`                      | technology + product normalizzati             |
| **Refs**               | `refs`                      | URL NVD + riferimenti sorgente               |
| **Ease of Resolution** | `easeofresolution`          | Da CVSS Attack Complexity (AC)               |
| **Impact**             | `impact`                    | C/I/A da CVSS vector                         |
| Custom fields          | `epss_score`, `kev_exploited`, etc. | Campi custom Faraday (se configurati)  |

### Dettaglio Technical Details (`data`)

Il campo `data` appare come "Technical Details" in Faraday e contiene:
- **CVSS**: versione, vector string, base score, attack vector/complexity, scope, impact
- **EPSS**: score con percentile e indicatore rischio (🔴 >10%, 🟡 >1%, 🟢)
- **CISA KEV**: se sfruttata attivamente, deadline, azione richiesta, vendor/product

### Dettaglio colonna CVSS

Il blocco `cvss3` (o `cvss2`/`cvss4`) include:
- `vector_string`: stringa CVSS completa (es. `CVSS:3.1/AV:N/AC:L/...`)
- `base_score`: punteggio numerico (es. `9.8`)
- `base_severity`: label derivata (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NONE`)

Faraday usa questi tre campi per popolare la colonna CVSS nella UI.

#### CVSS sintetico (allineamento allo standard CVSS v3 di Faraday)

Quando la sorgente **non** fornisce un CVSS v3 “standard” utilizzabile da Faraday,
la pipeline genera un **CVSS sintetico** e lo scrive nel blocco `cvss3` così da
aggiornare/normalizzare il valore mostrato in Faraday alla metrica **CVSS v3**
(colonna CVSS), mantenendo comunque eventuali `cvss2`/`cvss4` se presenti.

---

## Architettura interna

| Funzione | Engine |
|---|---|
| Auth / status | `faraday-cli auth` (subprocess) |
| Workspace CRUD | Raw `requests` → `/_api/v3/ws` |
| Host CRUD | Raw `requests` → `/_api/v3/ws/{ws}/hosts` |
| Vuln CRUD | Raw `requests` → `/_api/v3/ws/{ws}/vulns` |
| Import JSON/CSV | Raw `requests` — pipeline bulk |
| Tool report / run | `faraday-cli` (subprocess) |
| Executive report | `faraday-cli` (subprocess) |

---

## Formato JSON custom

```json
{
  "cves": [
    {
      "name": "Uncontrolled Search Path Element",
      "cve": "CVE-2026-21420",
      "severity": "high",
      "host_ip": "0.0.0.0",
      "description": "...",
      "resolution": "...",
      "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2026-21420"],
      "cwe": ["CWE-427", "path-traversal"],
      "status": "opened",
      "confirmed": true,
      "tags": ["dell"],
      "tool": "dell DRM",
      "data": "── CVSS 3.1 ──\nBase Score: 7.3 (HIGH)\n...",
      "cvss3": {
        "vector_string": "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H",
        "base_score": 7.3,
        "base_severity": "HIGH"
      }
    }
  ]
}
```

## Formato CSV custom

Colonne: `name, cve, severity, description, host_ip, host_os, resolution,
refs (sep ;), cwe (sep ;), status, confirmed, tags (sep ;), tool, data`

---

## Variabile DEBUG

```bash
DEBUG=1 python faraday_manager.py import pentest_2026 --file cves.json
# mostra il traceback completo in caso di errore
```
