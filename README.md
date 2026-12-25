<div align="center">

# VEXORA

**A Unified Passive & Active Multi-Agent Security Assessment Platform**

*Graduation Project — Alexandria University, Faculty of Computer & Data Science (FCDS)*

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![CrewAI](https://img.shields.io/badge/CrewAI-1.15.54-FF2A4D?style=for-the-badge)
![Ollama](https://img.shields.io/badge/Ollama-qwen2.5%3A7b-111111?style=for-the-badge)
![FastMCP](https://img.shields.io/badge/FastMCP-SSE%20%3A8000-0F172A?style=for-the-badge)
![Scope](https://img.shields.io/badge/Scope-Authorized%20Labs%20Only-B91C38?style=for-the-badge)

</div>

---

## Overview

**VEXORA** combines **Level 1 passive triage** with a **Level 2A 7-tool active reconnaissance pipeline** orchestrated by local **CrewAI** agents powered by **Ollama (`qwen2.5:7b`)** over a **FastMCP SSE** bridge to **Kali Linux**. A deterministic Python merge engine normalizes tool artifacts into `unified_recon.json` and emits Neo4j-ready attack-graph seeds (`graph_seed`) with zero LLM token overhead.

> **Scope Notice:** This repository implements the **non-exploitative reconnaissance & attack-surface mapping phase** for authorized local security labs.

---

## Architecture

![VEXORA — Architecture & Data Flow](docs/vexora_architecture.jpg)

---

## End-to-End Recon Pipeline (Level 1 + Level 2A)

```mermaid
flowchart LR
    A["Passive JSON\n(optional)"] --> B["Triage\ntriage_parser +\nAgent_triage"]
    B --> C["Discovery\nSubfinder | Nmap\nWhatWeb"]
    C --> D["Live Filter\nhttpx"]
    D --> E["Surface & Secrets\nKatana -fx | dirsearch\nSecretFinder"]
    E --> F["Merge & Graph\nrecon_merge.py\nunified_recon.json\nNeo4j graph_seed"]
```

---

## Quick Start

> Full step-by-step instructions (including Docker practice labs and WSL2 networking notes) are in [README_SETUP.md](README_SETUP.md).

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
├── README.md                              # Project overview & architecture
├── README_SETUP.md                        # Full teammate setup guide
├── START_DASHBOARD.bat                    # 1-click Web UI launcher (:8050)
├── START_CLI_LAB.bat                      # 1-click local lab CLI runner
├── benchmarks/
│   ├── wave1_suite_summary.json           # Wave 1 lab summary data
│   └── wave2_suite_summary.json           # Wave 2 lab summary data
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
    ├── vexora_architecture.jpg            # Architecture & data flow poster
    ├── VEXORA_Final_11_Tests_Report.pdf   # Full evaluation report (text & tables)
    ├── Passive_Scanner_Evaluation_Report.pdf
    ├── ENTERPRISE_LAB_GUIDE.md
    ├── ENTERPRISE_LAB_GROUND_TRUTH.json
    └── PROJECT_MEGA_*.pdf                 # Pre-rename archived reports
```

---

## Authorized Use & Ethics

VEXORA is built strictly for **academic research and authorized local testing**. `safety_guard.py` enforces target scope validation across both Windows and Kali before tool execution. Never run active reconnaissance against systems you do not own or have explicit written permission to test.
