# VEXORA — Full Project Setup & Teammate Run Guide

**AI-Driven Decision Support System for Penetration Testing & Passive Web Security Inspection**  
*(Level 1 Passive Triage + Level 2A 7-Tool Active Recon + Real-Time Local LLM Decisions + Simple Red-Team Web UI + Neo4j Graph Seed)*

---

## Folder Structure

- **`windows_brain/`** — Run on **Windows** (CrewAI Agents, Level 1 Triage, LLM Decision Points, Recon Orchestrator, Deterministic Merge Engine, and the simplified **Black & Crimson Web UI** `dashboard.py` + `ui/`).
- **`kali_server/`** — Copy to **Kali Linux / WSL2** (`server.py` FastMCP SSE server, `parsers.py`, `safety_guard.py`, `mega_vuln_lab.py`, `mega_enterprise_lab.py`, and updated `requirements_kali.txt`).
- **`benchmarks/`** — Wave 1 + Wave 2 summary JSONs (`wave1_suite_summary.json`, `wave2_suite_summary.json`) so the UI's **`Paper Table`** tab loads all **10 cross-architecture benchmark results** immediately.
- **`docs/`** — Academic documentation, **`VEXORA_Final_11_Tests_Report.pdf`** (text-and-tables-only final report across all 11 live tests), architecture diagram, and Enterprise Lab guide.
- **`START_DASHBOARD.bat`** — 1-click launcher for the Web UI (`http://127.0.0.1:8050`).
- **`START_CLI_LAB.bat`** — 1-click CLI launcher (`python recon_manager.py --lab`).

---

## Step 1: Setup Kali Linux (VM or WSL2 `kali-linux`)

1. Copy the entire `kali_server/` folder to Kali (e.g., `~/mega_kali/`).
2. Install the required CLI recon tools:
   ```bash
   sudo apt-get update
   sudo apt-get install -y nmap whatweb dirsearch subfinder httpx-toolkit katana python3-venv python3-pip git curl unzip
   ```
   *(If `katana` is not in your apt repo, download the `linux_amd64` release binary from ProjectDiscovery GitHub into `/usr/local/bin/katana`.)*
3. Clone **SecretFinder** into `/opt/SecretFinder`:
   ```bash
   sudo git clone --depth 1 https://github.com/m4ll0k/SecretFinder.git /opt/SecretFinder
   ```
4. Create the Python virtual environment and install **all** Kali + SecretFinder dependencies (includes `requests_file`, `jsbeautifier`, `lxml`, `fastmcp`, `xmltodict`):
   ```bash
   python3 -m venv ~/mcp_env
   source ~/mcp_env/bin/activate
   pip install --upgrade pip
   pip install -r ~/mega_kali/requirements_kali.txt
   ```
5. *(Optional for virtual-host labs)* Add lab hostnames to `/etc/hosts` on Kali:
   ```bash
   echo "127.0.0.1 megalab.local admin.megalab.local api.megalab.local dev.megalab.local dead.megalab.local" | sudo tee -a /etc/hosts
   echo "127.0.0.1 nexuscorp.local api.nexuscorp.local admin.nexuscorp.local staging.nexuscorp.local dev.nexuscorp.local legacy.nexuscorp.local dead.nexuscorp.local" | sudo tee -a /etc/hosts
   ```
6. Start the **MCP Server** (`:8000/sse`) and optionally a local **Python Test Lab**:
   ```bash
   # Terminal 1 — FastMCP SSE Server (headless-safe stdin)
   cd ~/mega_kali
   ~/mcp_env/bin/python server.py </dev/null

   # Terminal 2 (Optional) — VEXORA VulnLab (:8888) OR NexusCorp Enterprise Lab (:9090)
   python3 ~/mega_kali/mega_vuln_lab.py --host 0.0.0.0 --port 8888
   # OR:
   # python3 ~/mega_kali/mega_enterprise_lab.py --host 0.0.0.0 --port 9090 --api-port 9091
   ```
   > Check your Kali IP with `hostname -I` (default expected by Windows is `192.168.1.2`; override with `$env:KALI_IP`).

---

## Step 2: Setup Windows (`windows_brain/`)

1. Install **Ollama** and pull `qwen2.5:7b` (also alias to `qwen2.5`, since `mcp_client.py` defaults to `ollama/qwen2.5`):
   ```powershell
   ollama pull qwen2.5:7b
   ollama cp qwen2.5:7b qwen2.5
   ollama list
   ```
2. Open PowerShell inside `windows_brain/`, create a virtual environment, and install dependencies:
   ```powershell
   cd windows_brain
   python -m venv venv
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
   .\venv\Scripts\Activate.ps1
   pip install -r requirements_windows.txt
   ```
3. Set `KALI_IP` to your Kali VM / WSL2 IP address:
   ```powershell
   $env:KALI_IP = "192.168.1.2"   # replace with `hostname -I` from Kali
   ```
4. Verify everything offline first (no Kali or Ollama required):
   ```powershell
   python test_full_recon_integration.py
   ```

---

## Step 3: Running the Platform

### Option A — Simple Web UI (Recommended)
Double-click **`START_DASHBOARD.bat`** (or run `python dashboard.py` inside `windows_brain/`) and open:
- **http://127.0.0.1:8050**

Views in the top bar:
- **`Scan`** — 2-step launcher: enter a Target URL/IP (or click a quick-pick), choose **Quick Check / Standard Scan / Full Scan**, and click **Start Scan**. Power-user flags live inside **Advanced options**.
- **`Results`** — Inspect Findings, AI Summary, Attack Map, Live Log, and export `unified_recon.json`.
- **`Labs`** — 1-click **Start Lab / Stop / Scan This Lab** for local Python labs and pulled Docker images.
- **`Paper Table`** — Pre-loaded 10-lab Wave 1 + Wave 2 research benchmark matrix.

### Option B — Command Line (CLI)
```powershell
# Local VEXORA VulnLab (Level 1 + Level 2A):
python recon_manager.py --lab

# Custom target without passive JSON:
python recon_manager.py --domain "" --host 127.0.0.1 --url http://127.0.0.1:8888 --passive none --skip-triage

# NexusCorp Enterprise Lab with Level 1 Passive Triage:
python recon_manager.py --domain "" --host 127.0.0.1 --url http://127.0.0.1:9090 --passive nexuscorp_passive_output.json --httpx-limit 30
```

Outputs (`intel_brief.json`, `unified_recon.json`, `manifest.json`, `crew.log`) are saved automatically under `~/mega_runs/<run_id>/`.

---

## Step 4: Optional Docker Benchmark Labs (Used in the Final Report)

```powershell
# Pull any subset of the benchmark images:
docker pull erev0s/vampi:latest                 # Python/Flask REST + OpenAPI (:5000)
docker pull vulnerables/web-dvwa:latest         # Apache/PHP SSR (:8081)
docker pull webgoat/webgoat:latest              # Java/Spring Boot (:8082)
docker pull bkimminich/juice-shop:latest        # Angular SPA (:3000, set NODE_OPTIONS=--max-old-space-size=2048)
docker pull citizenstig/nowasp:latest           # OWASP Mutillidae II (:8083)
docker pull dolevf/dvga:latest                  # GraphQL API (:5013)
docker pull appsecco/dvna:sqlite                # Node.js/Express SSR (:9095)
docker pull vulhub/httpd:2.4.49                 # Real CVE-2021-41773 (:8084)
docker pull tleemcjr/metasploitable2:latest     # Legacy multi-service Linux (:8085)
```

> **WSL2 Note:** If running Kali inside WSL2 and labs in Docker Desktop on Windows, use your WSL2 gateway IP (e.g., `172.19.0.1`) instead of `127.0.0.1` as the target host. Remember that gateway Nmap scans will also see Windows host ports (`135/139/445/2179/5357`).

---

## Troubleshooting Notes

- **Go tools (`httpx-toolkit`, `katana`, `subfinder`) hang when `server.py` runs headless:** Fixed in this release — all subprocess calls in `kali_server/parsers.py` pass `stdin=subprocess.DEVNULL`.
- **SecretFinder `ModuleNotFoundError: No module named 'requests_file'`:** Fixed in this release — `requests_file` and all SecretFinder deps are listed in `kali_server/requirements_kali.txt`.
- **Juice Shop OOM crash under `dirsearch -t 20`:** Launch Juice Shop with `-e NODE_OPTIONS=--max-old-space-size=2048` and ensure adequate host RAM.
- **Kaspersky / Antivirus flags `http://127.0.0.1:8050/api/status` as `not-a-virus:HEUR`:** False positive triggered because the local status JSON lists recon tool names alongside a Python command line. Add **only** `http://127.0.0.1:8050/*` to your antivirus Safe Browsing Trusted URLs list (do not disable AV globally).
- **Dashboard `Cache-Control`:** All UI assets now send `no-store, must-revalidate` so updates take effect immediately on refresh.
