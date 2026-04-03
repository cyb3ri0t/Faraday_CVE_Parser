# Faraday CVE Enricher — Guida Completa

Gestione CVE senza host fisico, mapping campi avanzato, enrichment EPSS + CISA KEV.

---

## Il problema: CVE senza host

Faraday richiede un `parent` (host) per ogni vulnerabilità. Per CVE che provengono
da intelligence feeds o database generici — senza un IP specifico — si usano
**host virtuali RFC 5737**.

### Strategia host virtuali per technology

```
technology: "dell"   → host IP 192.0.2.1  hostname: virtual-dell
technology: "google" → host IP 192.0.2.2  hostname: virtual-google
technology: "zabbix" → host IP 192.0.2.3  hostname: virtual-zabbix
```

Il range **192.0.2.0/24** è riservato dalla RFC 5737 per documentazione/test:
non compare mai in ambienti reali, quindi non collude mai con i tuoi host reali.

Con `--single-host` tutte le CVE vanno su un unico host `0.0.0.0 / N/D`.

---

## Workflow completo

```bash
pip install requests rich

# Step 1 — Arricchisci il tuo DB (EPSS + CISA KEV + CVSS parsing)
python enrich_cves.py --input my_db.json --output faraday_ready.json

# Step 2 — Importa su Faraday
python faraday_manager.py workspace create vuln_intel_2026
python faraday_manager.py import vuln_intel_2026 --file faraday_ready.json

# Step 3 — Verifica
python faraday_manager.py vuln list vuln_intel_2026 --severity critical
python faraday_manager.py vuln list vuln_intel_2026 --severity high
```

---

## Mapping campi: tuo JSON → Faraday

| Campo originale | Campo Faraday | Note |
|---|---|---|
| `title` (senza prefisso CVE-ID) | `name` | Solo descrizione nella UI |
| `description` | `description` | Testo completo |
| `severity` (HIGH) | `severity` (high) | Normalizzato lowercase |
| `cve` | `cve` + `refs[0]` NVD | Colonna nativa CVE + URL NVD |
| `cwe` (CWE-427: …) + `category` | `cwe` → `["CWE-427", "path-traversal"]` | Codice CWE + categorie in lista |
| `references` | `refs` | Array URL |
| `solution_overview` + `solution_actions` | `resolution` | Concatenati con bullet list |
| `technology` + `product` | `tool` | Colonna nativa Tool |
| `technology` + `product` | `tags` | Tag normalizzati |
| `false_positive: true` | `status: "risk-accepted"` | Rimappa automaticamente |
| `false_positive: false` | `confirmed: true` | |
| **CVSS vectorString** | `cvss3` / `cvss4` | `vector_string`, `base_score`, `base_severity` |
| **CVSS vectorString → C:H/I:H/A:H** | `impact` | Parsing automatico (roadmap: AI) |
| **CVSS vectorString → AC:L** | `easeofresolution: "simple"` | AC:L→simple, AC:H→difficult |
| `metrics.vectorString` + EPSS + KEV | `data` | Technical Details strutturato con legenda |
| *(nessun host)* | `host_ip: "0.0.0.0"` | Default single host (o RFC 5737 con `--per-technology`) |
| `published_date` | `data` + custom fields | |
| `technology` | custom fields | |

---

## CVSS Vector → campi Faraday

Il parser legge il `vectorString` e popola automaticamente questi campi:

```
CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H
       │    │    │    │    │   │    │    │
       │    │    │    │    │   │    │    └─ A:H  → impact.availability = true
       │    │    │    │    │   │    └────── I:H  → impact.integrity = true
       │    │    │    │    │   └─────────── C:H  → impact.confidentiality = true
       │    │    │    │    └─────────────── S:U  → scope = "unchanged"
       │    │    │    └──────────────────── UI:R → user_interaction = "required"
       │    │    └───────────────────────── PR:L → privileges_required = "low"
       │    └────────────────────────────── AC:L → easeofresolution = "simple"
       └─────────────────────────────────── AV:L → attack_vector = "local"
                                                    is_network_exploitable = false
```

### Mappa completa CVSS → Faraday

| CVSS campo | Valore | Faraday campo | Valore |
|---|---|---|---|
| AV (Attack Vector) | N (Network) | `attack_vector` | "network" |
| AV | A (Adjacent) | `attack_vector` | "adjacent-network" |
| AV | L (Local) | `attack_vector` | "local" |
| AV | P (Physical) | `attack_vector` | "physical" |
| AV | N | `is_network_exploitable` | `true` |
| AC (Attack Complexity) | L (Low) | `easeofresolution` | "simple" |
| AC | H (High) | `easeofresolution` | "difficult" |
| PR (Privileges Required) | N | `privileges_required` | "none" |
| PR | L | `privileges_required` | "low" |
| PR | H | `privileges_required` | "high" |
| UI (User Interaction) | N | `user_interaction` | "none" |
| UI | R | `user_interaction` | "required" |
| C/I/A | N (None) | `impact.*` | `false` |
| C/I/A | L (Low) | `impact.*` | `true` |
| C/I/A | H (High) | `impact.*` | `true` |
| S (Scope) | U | `scope` | "unchanged" |
| S | C | `scope` | "changed" |

---

## Sistema di Tags

Tags derivati automaticamente da technology e product:

```
technology:    "zabbix"             → tag "zabbix"
product:       "ADSelfService Plus" → tag "adselfservice-plus"
```

Esempio:
```json
"tags": ["dell", "repository-manager"]
```

I tag sono normalizzati (minuscolo, spazi → trattino, dedup).

---

## Enrichment: EPSS (FIRST.org)

L'**Exploit Prediction Scoring System** stima la probabilità che una CVE
venga sfruttata in natura nei prossimi 30 giorni.

```
API: https://api.first.org/data/v1/epss?cve=CVE-2026-21420

Risposta:
{
  "epss": 0.0021,        ← probabilità (0-1)
  "percentile": 0.123    ← percentile rispetto a tutte le CVE note
}
```

| Soglia EPSS | Interpretazione | Tag aggiunto |
|---|---|---|
| > 0.10 (10%) | Alta probabilità di exploit | `high-epss` |
| 0.01 – 0.10 | Media probabilità | `medium-epss` |
| < 0.01 | Bassa probabilità | `low-epss` |

I valori EPSS vengono scritti nel campo `data` e nei campi `epss_score` / `epss_percentile`
dell'output arricchito (disponibili per Custom Attributes Faraday).

---

## Enrichment: CISA KEV

Il **Known Exploited Vulnerabilities** catalog di CISA elenca CVE attivamente
sfruttate da threat actor reali. Matchare una CVE su questo catalogo è il
segnale di rischio più alto disponibile.

```
Feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

Campi aggiunti se CVE è in KEV:
- kev_exploited:  true
- kev_due_date:   "2024-12-31"    ← scadenza remediation CISA
- kev_action:     "Apply patches..." ← azione richiesta
```

**Se una CVE ha `kev_exploited: true`:**
- `status` → rimane `opened` ma tag `actively-exploited` + `cisa-kev`
- Nel campo `data` compare: `⛔ CISA KEV: ACTIVELY EXPLOITED IN THE WILD`
- Priorità remediation immediata

---

## Faraday Custom Attributes

Per esporre EPSS, KEV e technology come colonne nella UI Faraday, crea
**Custom Attributes** prima dell'import.

Dalla UI Faraday: *Settings → Custom Attributes → Add*

| Field name | Display name | Tipo |
|---|---|---|
| `epss_score` | EPSS Score | `str` |
| `epss_percentile` | EPSS Percentile | `str` |
| `kev_exploited` | CISA KEV | `str` |
| `technology` | Technology | `str` |
| `published_date` | Published Date | `str` |

Questi vengono inviati automaticamente in `custom_fields` durante l'import.

---

## Colonne native Faraday usate dall'enricher

| Colonna UI | Campo payload | Origine |
|---|---|---|
| **Name** | `name` | Titolo senza prefisso CVE-ID |
| **CVE** | `cve` | CVE-YYYY-NNNNN |
| **Severity** | `severity` | Normalizzato da sorgente |
| **CWE** | `cwe` | Lista: codice CWE + categorie (es. `["CWE-427", "path-traversal"]`) |
| **CVSS** | `cvss3` / `cvss4` | `vector_string` + `base_score` + `base_severity` |
| **Tool** | `tool` | technology + product |
| **Description** | `description` | Testo descrittivo |
| **Technical Details** | `data` | CWE, CVSS breakdown + legenda, EPSS, CISA KEV |
| **Resolution** | `resolution` | Overview + remediation steps |
| **Tags** | `tags` | technology + product normalizzati |
| **Ease of Resolution** | `easeofresolution` | Da CVSS AC (low→simple, high→difficult) |
| **Refs** | `refs` | NVD URL + riferimenti sorgente |

---

## Roadmap: arricchimento AI-driven

I seguenti campi sono attualmente calcolati in modo statico dal CVSS vector.
Nelle prossime versioni verranno arricchiti con analisi AI sul contesto
specifico di ogni CVE (descrizione, tecnologia, ambiente):

| Campo | Stato attuale | Evoluzione prevista |
|---|---|---|
| **Impact** (C/I/A) | Derivato da CVSS vector (C:H→true, ecc.) | AI analizzerà la descrizione per stimare impatto reale nel contesto del cliente |
| **Policy Violations** | Vuoto | AI classificherà le CVE in categorie di policy/compliance (PCI-DSS, HIPAA, ISO 27001, ecc.) in base a CWE, descrizione e contesto |
| **Owner** | Auto-assegnato dall'utente API Faraday | Assegnazione automatica basata su technology/team mapping |

---

## Formato JSON arricchito

Struttura di ogni CVE nel file enriched dopo l'enrichment:

```json
{
  "name":             "Uncontrolled Search Path Element in Dell Repository Manager",
  "cve":              "CVE-2026-21420",
  "severity":         "high",
  "description":      "...",
  "resolution":       "Aggiornare a 3.4.8...\n\nRemediation steps:\n  • ...",
  "refs":             ["https://nvd.nist.gov/...", "https://dell.com/..."],
  "cwe":              ["CWE-427", "path-traversal"],
  "status":           "opened",
  "confirmed":        true,
  "easeofresolution": "simple",
  "impact":           { "confidentiality": true, "integrity": true, "availability": true },
  "tags":             ["dell"],
  "tool":             "dell DRM",
  "data":             "Published    : 2026-02-23\nCWE          : CWE-427 (path-traversal)\n\n── CVSS 3.1 ──\nBase Score   : 7.3 (HIGH)\nVector       : CVSS:3.1/AV:L/AC:L/...\n...\n── Legenda CVSS Vector ──\n  AV:L = Attack Vector: Local\n  AC:L = Attack Complexity: Low\n  ...",
  "cvss3":            { "vector_string": "CVSS:3.1/AV:L/...", "base_score": 7.3, "base_severity": "HIGH" },
  "host_ip":          "0.0.0.0",
  "epss_score":       0.0021,
  "kev_exploited":    false,
  "technology":       "dell"
}
```

---

## Opzioni CLI di enrich_cves.py

```bash
# Enrichment completo (EPSS + CISA KEV)
python enrich_cves.py -i my_db.json                    # → my_db_enrich.json
python enrich_cves.py -i my_db.json -o faraday_ready.json

# Solo parsing CVSS, niente API esterne
python enrich_cves.py -i my_db.json --no-epss --no-kev

# Un host virtuale RFC 5737 per technology (default: 0.0.0.0 unico)
python enrich_cves.py -i my_db.json --per-technology
```

