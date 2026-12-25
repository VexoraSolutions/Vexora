<div align="center">

# VEXORA

**A Unified Passive & Active Multi-Agent Security Assessment Platform**

*Graduation Project — Alexandria University, Faculty of Computer & Data Science (FCDS)*  
*(Formerly prototyped as Project MEGA)*

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![CrewAI](https://img.shields.io/badge/CrewAI-1.15.54-FF2A4D?style=for-the-badge)
![Ollama](https://img.shields.io/badge/Ollama-qwen2.5%3A7b-111111?style=for-the-badge)
![FastMCP](https://img.shields.io/badge/FastMCP-SSE%20%3A8000-0F172A?style=for-the-badge)
![Status](https://img.shields.io/badge/Phase-Recon%20Evaluated-22C55E?style=for-the-badge)
![Scope](https://img.shields.io/badge/Scope-Authorized%20Labs%20Only-B91C38?style=for-the-badge)

</div>

---

## Overview

**VEXORA** combines **Level 1 passive triage** with a **Level 2A 7-tool active reconnaissance pipeline** orchestrated by local **CrewAI** agents powered by **Ollama (`qwen2.5:7b`)** over a **FastMCP SSE** bridge to **Kali Linux**. A deterministic Python merge engine normalizes tool artifacts into `unified_recon.json` and emits Neo4j-ready attack-graph seeds (`graph_seed`) with zero LLM token overhead.

> **Important Scope Notice:** This repository implements and evaluates the **non-exploitative reconnaissance & attack-surface mapping phase only** against authorized local benchmarks (`127.0.0.1` / isolated Docker labs). **0 vulnerabilities are marked confirmed** at this stage.

---

## Architecture

```mermaid
flowchart LR
    subgraph WIN["Windows Brain (Orchestrator & UI)"]
        UI["VEXORA Web UI\nStarlette :8050"]
        ORCH["recon_manager.py\nLevel 1 + 2A Orchestrator"]
        LLM["Ollama qwen2.5:7b\nLocal Decision Turns"]
        MERGE["recon_merge.py\nDeterministic Merge"]
    end

    subgraph GUARD["Gatekeeper"]
        SG["safety_guard.py\nScope & SSRF Filter"]
    end

    subgraph KALI["Kali Linux / WSL2 Muscles (:8000/sse)"]
        MCP["FastMCP Server\nserver.py + parsers.py"]
        TOOLS["7 Recon Tools\nSubfinder | Nmap | WhatWeb\nhttpx | Katana | dirsearch | SecretFinder"]
    end

    subgraph OUT["Outputs"]
        UNI["unified_recon.json\nweb_attack_targets"]
        GRAPH["Neo4j graph_seed\nNodes & Edges"]
    end

    UI --> ORCH
    ORCH <--> LLM
    ORCH --> SG
    SG -->|"Validated SSE RPC"| MCP
    MCP --> TOOLS
    TOOLS --> MCP
    MCP --> MERGE
    MERGE --> UNI
    MERGE --> GRAPH
```

### Legacy Prototype Architecture Poster

> *Note: The visual below was generated during the earlier **Project MEGA** prototype phase (before renaming to **VEXORA**).*

![VEXORA Legacy Prototype Architecture](docs/project_mega_architecture.jpg)

---

## End-to-End Recon Pipeline (Level 1 + Level 2A)

```mermaid
flowchart TD
    L1["Passive Scan JSON\n(optional Level 1 input)"] --> TP["triage_parser.py\nDeterministic Extractor"]
    TP --> AT["Agent_triage.py\n-> intel_brief.json"]
    AT --> D1["post_triage\nLLM Priorities"]

    D1 --> S1["Subfinder\n(public domains only)"]
    D1 --> S2["Nmap -sV\nPorts & Banners"]
    D1 --> S3["WhatWeb\nTech Fingerprint"]

    S1 --> HX["httpx\nLive URL Filtering"]
    S2 --> HX
    S3 --> HX

    HX --> KT["Katana -fx\nCrawling, Forms & JS"]
    KT --> DS["dirsearch\nHidden Paths & APIs"]
    DS --> SF["SecretFinder\nJS Keys + Noise Filter"]

    SF --> MG["recon_merge.py\nScope-Filtered Classification\n+ Neo4j graph_seed"]
    MG --> OUT["unified_recon.json\n+ manifest.json + crew.log"]
```

---

## Empirical Evaluation — 11 Live Recon Tests

All runs were executed locally on **Ollama `qwen2.5:7b` (Q4_K_M, `8192` ctx)** + **WSL2 Kali FastMCP SSE** + **Windows Python 3.12 / CrewAI 1.15.54**. Six earlier baseline runs documented in `docs/PROJECT_MEGA_Testing_and_Validation_Report.pdf` are kept **separate** to prevent double-counting.

### Aggregate Metrics

| Metric | Measured Value | Notes |
| --- | ---: | --- |
| Live Executions | **11** | 1 Prior Run + 5 Wave 1 + 5 Wave 2 (`10` distinct targets) |
| Total Wall-Clock Runtime | **3,633.02 s** (`60.55 min`) | Range: `239.4 s` – `503.3 s` |
| Active Tool Executions Succeeded | **66 / 66** (`100.0%`) | `11` Subfinder stages intentionally skipped on IP-only labs |
| LLM Decisions Valid JSON | **58 / 58** (`100.0%`) | `0` parse errors, `0` timeouts, `0` out-of-scope hallucinations |
| Logged Decision Tokens | **58,910** | `46,476` prompt / `12,434` completion / `6,993` cached (`15.0%`) |
| Crawled URLs (Katana) | **2,101** | Pre-patch raw crawl total |
| Forms Extracted (`-fx`) | **107** | Static HTML forms (`0` on client-side SPA / API-only targets) |
| Hidden Paths (dirsearch) | **164** | Includes `/.git/`, `/openapi.json`, `/console`, `/cgi-bin/` |
| SecretFinder Kept / Dropped | **11 / 304** | `5` real (NexusCorp) + `6` residual minified-JS FPs (Juice Shop `fa5431`) |
| Neo4j Graph Seed | **844 nodes / 1,093 edges** | Deterministic Python merge (`0` LLM tokens, ~2.6 s/run) |
| Confirmed Vulnerabilities | **0** | Non-exploitative recon phase only |

### Per-Run Results Matrix

| # | Batch | Lab Key | Run ID | Time (s) | Tokens | Crawled | In-Origin (Sample) | Forms | Paths | Secrets (K/FP) | Graph (N/E) |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Prior | `juiceshop_prior` | `recon_1798155744_fa5431` | 353.0 | 3,934 | 68 | 25/68 | 0 | 1 | 6/196 | 84/84 |
| 2 | Wave 1 | `vampi` | `recon_1798176344_b6e987` | 263.2 | 3,149 | 1 | 1/1 | 0 | 3 | 0/81 | 16/15 |
| 3 | Wave 1 | `dvwa` | `recon_1798176611_efd8d0` | 262.4 | 5,356 | 4 | 4/4 | 1 | 22 | 0/0 | 46/45 |
| 4 | Wave 1 | `webgoat` | `recon_1798176889_23dfac` | 290.8 | 4,154 | 8 | 8/8 | 2 | 6 | 0/0 | 35/36 |
| 5 | Wave 1 | `juiceshop_clean` | `recon_1798177186_046b00` | 398.5 | 3,090 | 68 | 25/68 | 0 | 1 | 0/0\* | 79/79 |
| 6 | Wave 1 | `nexuscorp_l1_l2a` | `recon_1798177589_824b54` | 503.3 | 10,470 | 47 | 47/47 | 4 | 25 | 5/15 | 136/139 |
| 7 | Wave 2 | `mutillidae` | `recon_1798179363_cb11c8` | 426.2 | 10,367 | 590 | 125/200 | 20 | 80 | 0/7 | 191/297 |
| 8 | Wave 2 | `dvga` | `recon_1798179791_dc2adb` | 261.8 | 2,909 | 21 | 21/21 | 0 | 2 | 0/3 | 36/35 |
| 9 | Wave 2 | `dvna` | `recon_1798180056_920e4e` | 280.1 | 3,840 | 16 | 16/16 | 3 | 5 | 0/2 | 41/42 |
| 10 | Wave 2 | `httpd_2449` | `recon_1798180340_035448` | 239.4 | 2,892 | 1 | 1/1 | 0 | 3 | 0/0 | 14/13 |
| 11 | Wave 2 | `metasploitable2` | `recon_1798180591_641c18` | 354.3 | 8,749 | 1,277 | 149/200 | 77 | 16 | 0/0 | 166/308 |

*\*`juiceshop_clean` (`046b00`) started at a verified **0/118** challenge baseline; `1` newly solved challenge (`errorHandlingChallenge`) was logged before a Linux cgroup OOM kill (`exit=137`) occurred during SecretFinder. On `juiceshop_prior` (`fa5431`), `4/118` challenges were restored via browser cookies before Nmap and only `1/118` (`securityPolicyChallenge`) was newly solved. Full transparency notes and per-tool breakdowns are in [docs/VEXORA_Final_11_Tests_Report.pdf](docs/VEXORA_Final_11_Tests_Report.pdf).*

### Key Takeaways & Post-Audit Fixes

- **Architecture dictates static yield:** SSR apps (`DVWA`, `WebGoat`, `Mutillidae II`, `DVNA`, `Metasploitable 2`) yielded high form and path discovery; `DVNA` (Node.js SSR) hit 100% same-origin URLs vs. `Juice Shop` (Angular SPA) at `0` static forms.
- **NexusCorp L1+L2A ground truth:** `5/5` planted secrets retained and `15/15` noise traps dropped (`100%` precision & recall on SecretFinder), `4/4` POST forms recovered, `2/2` WAF 403 traps filtered.
- **Post-audit patches (applied after the 11 live runs):**
  - `kali_server/requirements_kali.txt` — added missing SecretFinder dependencies (`requests_file`, `jsbeautifier`, `lxml`, `requests`, `urllib3`).
  - `kali_server/parsers.py` — added `stdin=subprocess.DEVNULL` on tool subprocess calls to prevent headless Go binary hangs.
  - `kali_server/server.py` — added `_validate_optional_run_id` across the remaining 5 MCP tools.
  - `windows_brain/recon_merge.py` — added `_is_host_in_scope` / `allowed_hosts` filtering (offline re-check cleared external-origin false positives: Juice Shop IDOR `1 -> 0`, Mutillidae IDOR `23 -> 4`, SQLi `24 -> 20`, CmdI/SSTI `1 -> 0`, XSS `15 -> 14`, Metasploitable 2 IDOR `8 -> 6`).
  - `windows_brain/dashboard.py` — Starlette `BaseHTTPMiddleware` (`no-store`), portable `benchmarks/` loader, Metasploitable 2 startup exec.

---

## Quick Start

> Full step-by-step instructions (including Docker benchmark images and WSL2 networking notes) are in [README_SETUP.md](README_SETUP.md).

### 1. Kali Linux / WSL2 (`kali_server/`)

```bash
sudo apt-get update && sudo apt-get install -y nmap whatweb dirsearch subfinder httpx-toolkit katana python3-venv git
sudo git clone --depth 1 https://github.com/m4ll0k/SecretFinder.git /opt/SecretFinder
python3 -m venv ~/mcp_env && source ~/mcp_env/bin/activate
pip install -r kali_server/requirements_kali.txt
python server.py </dev/null
```

### 2. Windows Orchestrator & Web UI (`windows_brain/`)

```powershell
ollama pull qwen2.5:7b
ollama cp qwen2.5:7b qwen2.5

cd windows_brain
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements_windows.txt
$env:KALI_IP = "<your-kali-ip>"

# Offline regression suite (no Kali/Ollama needed)
python test_full_recon_integration.py

# Launch simplified black-and-crimson Web UI at http://127.0.0.1:8050
python dashboard.py
```

Or double-click **`START_DASHBOARD.bat`** (`http://127.0.0.1:8050`) / **`START_CLI_LAB.bat`**.

---

## Repository Structure

```text
Vexora/
├── README.md                              # Project overview & evaluation summary
├── README_SETUP.md                        # Full teammate setup guide
├── START_DASHBOARD.bat                    # 1-click Web UI launcher (:8050)
├── START_CLI_LAB.bat                      # 1-click local lab CLI runner
├── benchmarks/
│   ├── wave1_suite_summary.json           # Wave 1 (5 labs) raw summary
│   └── wave2_suite_summary.json           # Wave 2 (5 labs) raw summary
├── kali_server/
│   ├── server.py                          # FastMCP SSE server (:8000)
│   ├── parsers.py                         # Subprocess wrappers & JSON parsers
│   ├── safety_guard.py                    # Scope & SSRF gatekeeper
│   ├── mega_vuln_lab.py                   # Built-in local vulnerable mock lab
│   ├── mega_enterprise_lab.py             # NexusCorp multi-tier L1+L2A lab
│   └── requirements_kali.txt              # Kali + SecretFinder Python deps
├── windows_brain/
│   ├── Agent_triage.py                    # Level 1 passive triage agent
│   ├── Agent_{subdomain,nmap,whatweb,httpx,katana,dirsearch,secretfinder}.py
│   ├── decisions.py                       # 6-point LLM decision module
│   ├── recon_manager.py                   # Pipeline orchestrator
│   ├── recon_merge.py                     # Deterministic merge + graph_seed
│   ├── triage_parser.py                   # Passive JSON extractor
│   ├── mcp_client.py                      # FastMCP SSE + Ollama LLM factory
│   ├── safety_guard.py                    # Mirrored scope gatekeeper
│   ├── dashboard.py                       # Starlette UI backend (:8050)
│   ├── ui/                                # Minimal black & crimson SPA
│   ├── *_passive_output.json              # Local passive scan fixtures
│   ├── test_full_recon_integration.py     # Offline integration test suite
│   └── requirements_windows.txt           # Windows Python deps
└── docs/
    ├── VEXORA_Final_11_Tests_Report.pdf   # Final 11-test report (text & tables)
    ├── Passive_Scanner_Evaluation_Report.pdf
    ├── ENTERPRISE_LAB_GUIDE.md
    ├── ENTERPRISE_LAB_GROUND_TRUTH.json
    ├── project_mega_architecture.jpg      # Legacy prototype architecture image
    └── PROJECT_MEGA_*.pdf                 # Pre-rename archived reports
```

---

## Authorized Use & Ethics

VEXORA is built strictly for **academic research and authorized local testing**. `safety_guard.py` enforces target scope validation across both Windows and Kali before tool execution. Never run active reconnaissance against systems you do not own or have explicit written permission to test.
