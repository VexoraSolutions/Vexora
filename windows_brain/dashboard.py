#!/usr/bin/env python3
"""
dashboard.py — VEXORA Red-Team Command Center (Starlette + Uvicorn)
Run: python dashboard.py
Open: http://127.0.0.1:8050
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

ROOT_DIR = Path(__file__).resolve().parent
UI_DIR = ROOT_DIR / "ui"
PROJECT_ROOT = ROOT_DIR.parent.parent  # GP1 - Fall 2026
RUNS_DIR = Path.home() / "mega_runs"
ENTERPRISE_LAB_PY = ROOT_DIR.parent / "kali_server" / "mega_enterprise_lab.py"
VULN_LAB_PY = ROOT_DIR.parent / "kali_server" / "mega_vuln_lab.py"

STAGES = [
    "triage",
    "subfinder",
    "nmap",
    "whatweb",
    "httpx",
    "katana",
    "dirsearch",
    "secretfinder",
    "merge",
]

# Strictly whitelisted local academic benchmark lab registry (no arbitrary shell execution)
LAB_REGISTRY: dict[str, dict[str, Any]] = {
    "vampi": {
        "name": "VAmPI",
        "stack": "Python / Flask + OpenAPI 3.0",
        "category": "API",
        "container": "rt-lab-vampi",
        "image": "erev0s/vampi:latest",
        "docker_args": ["-p", "0.0.0.0:5000:5000", "-e", "vulnerable=1"],
        "scan_url": "http://172.19.0.1:5000",
        "scan_host": "172.19.0.1",
        "test_type": "api_spa",
        "passive": None,
        "notes": "REST API with /openapi.json, /ui/, and Werkzeug /console.",
    },
    "dvwa": {
        "name": "DVWA",
        "stack": "Apache 2.4.25 / PHP / MariaDB",
        "category": "SSR",
        "container": "rt-lab-dvwa",
        "image": "vulnerables/web-dvwa:latest",
        "docker_args": ["-p", "0.0.0.0:8081:80"],
        "scan_url": "http://172.19.0.1:8081",
        "scan_host": "172.19.0.1",
        "test_type": "active_only",
        "passive": None,
        "notes": "Classic login-walled PHP SSR target with anti-CSRF user_token.",
    },
    "webgoat": {
        "name": "OWASP WebGoat",
        "stack": "Java / Spring Boot / Tomcat",
        "category": "Enterprise",
        "container": "rt-lab-webgoat",
        "image": "webgoat/webgoat:latest",
        "docker_args": ["-p", "0.0.0.0:8082:8080", "-p", "0.0.0.0:9092:9090"],
        "scan_url": "http://172.19.0.1:8082/WebGoat",
        "scan_host": "172.19.0.1",
        "test_type": "active_only",
        "passive": None,
        "notes": "Spring Boot app with exposed Actuator (/env, /configprops).",
    },
    "juiceshop": {
        "name": "OWASP Juice Shop",
        "stack": "Angular SPA / Node.js / Express",
        "category": "SPA",
        "container": "rt-lab-juiceshop",
        "image": "bkimminich/juice-shop:latest",
        "docker_args": ["-p", "0.0.0.0:3000:3000", "-e", "NODE_OPTIONS=--max-old-space-size=2048"],
        "scan_url": "http://172.19.0.1:3000",
        "scan_host": "172.19.0.1",
        "test_type": "api_spa",
        "passive": None,
        "notes": "Modern SPA with 118 challenges (verify 0/118 pre-scan).",
    },
    "mutillidae": {
        "name": "OWASP Mutillidae II",
        "stack": "Apache / PHP / MySQL (Unauth)",
        "category": "SSR",
        "container": "rt-lab-mutillidae",
        "image": "citizenstig/nowasp:latest",
        "docker_args": ["-p", "0.0.0.0:8083:80"],
        "scan_url": "http://172.19.0.1:8083",
        "scan_host": "172.19.0.1",
        "test_type": "active_only",
        "passive": None,
        "notes": "Rich unauthenticated PHP GET/POST pages (OWASP Top 10).",
    },
    "dvga": {
        "name": "DVGA (GraphQL)",
        "stack": "Python / Flask / Graphene GraphQL",
        "category": "GraphQL",
        "container": "rt-lab-dvga",
        "image": "dolevf/dvga:latest",
        "docker_args": ["-p", "0.0.0.0:5013:5013", "-e", "WEB_HOST=0.0.0.0"],
        "scan_url": "http://172.19.0.1:5013",
        "scan_host": "172.19.0.1",
        "test_type": "api_spa",
        "passive": None,
        "notes": "Damn Vulnerable GraphQL Application (/graphql, GraphiQL).",
    },
    "dvna": {
        "name": "Appsecco DVNA",
        "stack": "Node.js / Express / EJS / SQLite",
        "category": "NodeSSR",
        "container": "rt-lab-dvna",
        "image": "appsecco/dvna:sqlite",
        "docker_args": ["-p", "0.0.0.0:9095:9090"],
        "scan_url": "http://172.19.0.1:9095",
        "scan_host": "172.19.0.1",
        "test_type": "active_only",
        "passive": None,
        "notes": "Server-side rendered Node.js/Express app (contrasts SPA).",
    },
    "httpd_2449": {
        "name": "Vulhub Apache 2.4.49",
        "stack": "Apache HTTPD 2.4.49 (CVE-2021-41773)",
        "category": "RealCVE",
        "container": "rt-lab-httpd2449",
        "image": "vulhub/httpd:2.4.49",
        "docker_args": ["-p", "0.0.0.0:8084:80"],
        "scan_url": "http://172.19.0.1:8084",
        "scan_host": "172.19.0.1",
        "test_type": "active_only",
        "passive": None,
        "notes": "Real-CVE Apache path traversal target for version normalization.",
    },
    "metasploitable2": {
        "name": "Metasploitable 2",
        "stack": "Multi-Service Legacy Linux (15+ ports)",
        "category": "Network",
        "container": "rt-lab-metasploitable2",
        "image": "tleemcjr/metasploitable2:latest",
        "docker_args": [
            "-it",
            "-p", "0.0.0.0:2121:21",
            "-p", "0.0.0.0:2222:22",
            "-p", "0.0.0.0:2323:23",
            "-p", "0.0.0.0:8085:80",
            "-p", "0.0.0.0:8180:8180",
            "-p", "0.0.0.0:3306:3306",
            "-p", "0.0.0.0:5432:5432",
        ],
        "scan_url": "http://172.19.0.1:8085",
        "scan_host": "172.19.0.1",
        "test_type": "network_only",
        "passive": None,
        "notes": "Iconic multi-port network recon stress test (FTP/SSH/Telnet/DB/Web).",
    },
}

_LOCAL_PY_PROCS: dict[str, subprocess.Popen] = {}


def _docker_cmd(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
    )


def _get_docker_images_set() -> set[str]:
    try:
        r = _docker_cmd(["images", "--format", "{{.Repository}}:{{.Tag}}"], timeout=10)
        if r.returncode != 0:
            return set()
        return {line.strip() for line in r.stdout.splitlines() if line.strip()}
    except Exception:
        return set()


def _get_running_containers() -> dict[str, str]:
    try:
        r = _docker_cmd(["ps", "--format", "{{.Names}}|{{.Status}}"], timeout=10)
        if r.returncode != 0:
            return {}
        out = {}
        for line in r.stdout.splitlines():
            if "|" in line:
                name, st = line.split("|", 1)
                out[name.strip()] = st.strip()
        return out
    except Exception:
        return {}


class RunManager:
    """Manages one active recon_manager.py subprocess and broadcasts live SSE events."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.running: bool = False
        self.started_at: str | None = None
        self.finished_at: str | None = None
        self.exit_code: int | None = None
        self.current_run_id: str | None = None
        self.active_stage: str | None = None
        self.stages: dict[str, str] = {s: "idle" for s in STAGES}
        self.logs: deque[dict[str, Any]] = deque(maxlen=1500)
        self.cmd_display: str = ""
        self.seq: int = 0

    def _push_event(self, kind: str, payload: dict[str, Any]) -> None:
        self.seq += 1
        self.logs.append({
            "seq": self.seq,
            "ts": datetime.now().strftime("%H:%M:%S"),
            "kind": kind,
            **payload,
        })

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "running": self.running,
                "pid": self.proc.pid if (self.proc and self.running) else None,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "exit_code": self.exit_code,
                "run_id": self.current_run_id,
                "active_stage": self.active_stage,
                "stages": dict(self.stages),
                "cmd": self.cmd_display,
                "seq": self.seq,
            }

    def _parse_line_for_stages(self, line: str) -> None:
        m_run = re.search(r"run_id\s*=\s*([A-Za-z0-9_\-]+)", line)
        if m_run:
            self.current_run_id = m_run.group(1)

        if "[⏭️ LEVEL 1]" in line or "Passive Triage skipped" in line:
            self.stages["triage"] = "skipped"
        elif "[⚠️ LEVEL 1]" in line:
            self.stages["triage"] = "failed"
        for skip_tok, st_key in (
            ("SKIP Subfinder", "subfinder"),
            ("SKIP Nmap", "nmap"),
            ("SKIP WhatWeb", "whatweb"),
            ("SKIP httpx", "httpx"),
            ("SKIP Web Surface Recon", None),
        ):
            if skip_tok in line:
                if st_key is None:
                    for wk in ("katana", "dirsearch", "secretfinder"):
                        self.stages[wk] = "skipped"
                else:
                    self.stages[st_key] = "skipped"
        patterns = [
            ("triage", "LEVEL 1] Processing", "[✅ LEVEL 1]", None),
            ("subfinder", "[⚡ SUBFINDER]", "[✅ SUBFINDER]", "[❌ SUBFINDER]"),
            ("nmap", "[⚡ NMAP]", "[✅ NMAP]", "[❌ NMAP]"),
            ("whatweb", "[⚡ WHATWEB]", "[✅ WHATWEB]", "[❌ WHATWEB]"),
            ("httpx", "[⚡ HTTPX]", "[✅ HTTPX]", "[❌ HTTPX]"),
            ("katana", "[⚡ KATANA]", "[✅ KATANA]", "[❌ KATANA]"),
            ("dirsearch", "[⚡ DIRSEARCH]", "[✅ DIRSEARCH]", "[❌ DIRSEARCH]"),
            ("secretfinder", "[⚡ SECRETSCANNER]", "[✅ SECRETSCANNER]", "[❌ SECRETSCANNER]"),
            ("merge", "=== UNIFIED RECON", "FULL RECON PIPELINE VERIFIED", None),
        ]
        for stage, start_tok, ok_tok, fail_tok in patterns:
            if fail_tok and fail_tok in line:
                self.stages[stage] = "failed"
            elif ok_tok and ok_tok in line:
                self.stages[stage] = "done"
            elif start_tok and start_tok in line:
                self.active_stage = stage
                if self.stages[stage] == "idle":
                    self.stages[stage] = "running"

    def start(self, config: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if self.running:
                return {"ok": False, "error": "A scan is already running."}

            cmd = [sys.executable, "-u", str(ROOT_DIR / "recon_manager.py")]
            skip_triage = bool(config.get("skip_triage"))
            if config.get("lab"):
                cmd.append("--lab")
            else:
                cmd.extend(["--domain", str(config.get("domain") or "").strip()])
                cmd.extend(["--host", str(config.get("host") or "").strip()])
                cmd.extend(["--url", str(config.get("url") or "").strip()])
                if skip_triage:
                    cmd.extend(["--passive", "none"])
                elif config.get("passive"):
                    cmd.extend(["--passive", str(config["passive"]).strip()])

            if skip_triage:
                cmd.append("--skip-triage")
            if config.get("httpx_limit") is not None and str(config.get("httpx_limit")).strip() != "":
                try:
                    limit_val = max(1, min(500, int(config["httpx_limit"])))
                except (TypeError, ValueError):
                    return {"ok": False, "error": "Invalid httpx_limit (must be an integer)."}
                cmd.extend(["--httpx-limit", str(limit_val)])
            if config.get("skip_web_recon"):
                cmd.append("--skip-web-recon")

            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONUTF8"] = "1"

            self.running = True
            self.started_at = datetime.now().isoformat(timespec="seconds")
            self.finished_at = None
            self.exit_code = None
            self.current_run_id = None
            self.active_stage = "triage"
            self.stages = {s: "idle" for s in STAGES}
            self.logs.clear()
            self.cmd_display = " ".join(cmd)

            self._push_event("system", {"text": f"Launching: {self.cmd_display}"})

            self.proc = subprocess.Popen(
                cmd,
                cwd=str(ROOT_DIR),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
            )

            thread = threading.Thread(target=self._reader_loop, daemon=True)
            thread.start()
            return {"ok": True, "pid": self.proc.pid, "cmd": self.cmd_display}

    def _reader_loop(self) -> None:
        proc = self.proc
        if not proc or not proc.stdout:
            return
        try:
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                with self.lock:
                    self._parse_line_for_stages(line)
                    level = "info"
                    if "[❌" in line or "ERROR" in line or "FAILED" in line or "Traceback" in line:
                        level = "error"
                    elif "[✅" in line or "PASSED" in line or "VERIFIED" in line:
                        level = "success"
                    elif "[⚡" in line or "[🧠" in line or "[🛡️" in line:
                        level = "accent"
                    elif "⚠️" in line or "WARNING" in line:
                        level = "warn"
                    self._push_event("log", {"text": line, "level": level})
        finally:
            code = proc.wait()
            with self.lock:
                self.running = False
                self.exit_code = code
                self.finished_at = datetime.now().isoformat(timespec="seconds")
                if code == 0 and self.current_run_id:
                    rep_path = RUNS_DIR / self.current_run_id / "unified_recon.json"
                    rep = _safe_load_json(rep_path) if rep_path.exists() else None
                    has_val_errs = bool((rep or {}).get("validation", {}).get("errors"))
                    self.stages["merge"] = "failed" if has_val_errs else "done"
                elif code != 0:
                    self.stages["merge"] = "failed"
                self._push_event(
                    "done",
                    {
                        "text": f"Pipeline finished with exit code {code}.",
                        "exit_code": code,
                        "run_id": self.current_run_id,
                    },
                )

    def stop(self) -> dict[str, Any]:
        with self.lock:
            if not self.running or not self.proc:
                return {"ok": False, "error": "No active scan running."}
            try:
                self.proc.terminate()
                self._push_event("system", {"text": "Termination signal sent by user."})
                return {"ok": True}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}


manager = RunManager()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe_load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def list_runs_summary() -> list[dict[str, Any]]:
    if not RUNS_DIR.exists():
        return []
    items = []
    for p in RUNS_DIR.glob("*/unified_recon.json"):
        data = _safe_load_json(p)
        if not isinstance(data, dict):
            continue
        counts = data.get("counts", {})
        art = data.get("artifact_status", {})
        wat = data.get("attack_surface", {}).get("web_attack_targets", {})
        total_targets = sum(
            len(v) if isinstance(v, list) else (len(v.get("candidates", [])) if isinstance(v, dict) else 0)
            for v in wat.values()
        )
        decisions = data.get("llm_decisions", {})
        dec_ok = sum(1 for d in decisions.values() if isinstance(d, dict) and not d.get("error") and not d.get("skipped"))
        graph = data.get("graph_seed", {})
        mtime = p.stat().st_mtime
        items.append({
            "run_id": data.get("run_id", p.parent.name),
            "timestamp": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M"),
            "mtime": mtime,
            "target_url": data.get("scope", {}).get("active_url", ""),
            "target_domain": data.get("scope", {}).get("passive_domain", ""),
            "overall": data.get("validation", {}).get("overall", "unknown"),
            "tools_ok": sum(1 for v in art.values() if v == "success"),
            "tools_total": len(art),
            "decisions_ok": dec_ok,
            "decisions_total": len(decisions),
            "crawled_urls": counts.get("crawled_urls", 0),
            "forms": counts.get("forms", 0),
            "js_secrets": counts.get("js_secrets", 0),
            "classified_targets": total_targets,
            "graph_nodes": len(graph.get("nodes", [])),
            "graph_edges": len(graph.get("edges", [])),
        })
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


def list_passive_files() -> list[str]:
    files = sorted(p.name for p in ROOT_DIR.glob("*passive*.json"))
    return files or ["lab_passive_output.json"]


def load_all_benchmarks() -> list[dict[str, Any]]:
    records = []
    search_dirs = [
        (ROOT_DIR.parent / "benchmarks", "Wave 1"),
        (PROJECT_ROOT / "recon_benchmarks", "Wave 1"),
        (PROJECT_ROOT / "recon_benchmarks_wave2", "Wave 2"),
    ]
    seen_runs: set[str] = set()
    for folder, default_wave in search_dirs:
        candidates = (
            [(folder / "wave1_suite_summary.json", "Wave 1"), (folder / "wave2_suite_summary.json", "Wave 2")]
            if folder.name == "benchmarks"
            else [(folder / "suite_summary.json", default_wave)]
        )
        for sp, wave in candidates:
            if not sp.exists():
                continue
            data = _safe_load_json(sp)
            if isinstance(data, list):
                for entry in data:
                    if not isinstance(entry, dict):
                        continue
                    rid = str(entry.get("run_id") or entry.get("key") or "")
                    if rid and rid in seen_runs:
                        continue
                    if rid:
                        seen_runs.add(rid)
                    records.append({"wave": wave, **entry})
    return records


# ---------------------------------------------------------------------------
# HTTP Routes
# ---------------------------------------------------------------------------

async def index_page(request: Request):
    return FileResponse(UI_DIR / "index.html")


async def api_status(request: Request):
    try:
        import mcp_client
        ollama_url = mcp_client.OLLAMA_URL
        ollama_model = mcp_client.OLLAMA_MODEL
        kali_url = mcp_client.MCP_SERVER_URL
    except Exception:
        ollama_url = "http://localhost:11434"
        ollama_model = "ollama/qwen2.5"
        kali_url = "http://192.168.1.2:8000/sse"

    return JSONResponse({
        **manager.snapshot(),
        "passive_files": list_passive_files(),
        "env": {
            "ollama_url": ollama_url,
            "ollama_model": ollama_model,
            "kali_mcp_url": kali_url,
        },
    })


async def api_runs_list(request: Request):
    return JSONResponse({"runs": list_runs_summary()})


async def api_run_detail(request: Request):
    run_id = request.path_params["run_id"]
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", run_id):
        return JSONResponse({"error": "Invalid run_id"}, status_code=400)
    path = RUNS_DIR / run_id / "unified_recon.json"
    if not path.exists():
        return JSONResponse({"error": "Run not found"}, status_code=404)
    data = _safe_load_json(path)
    if data is None:
        return JSONResponse({"error": "Corrupt JSON"}, status_code=500)
    return JSONResponse(data)


async def api_runs_start(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {"lab": True}
    res = manager.start(body or {"lab": True})
    status = 200 if res.get("ok") else 409
    return JSONResponse(res, status_code=status)


async def api_runs_stop(request: Request):
    res = manager.stop()
    status = 200 if res.get("ok") else 400
    return JSONResponse(res, status_code=status)


async def api_benchmarks(request: Request):
    return JSONResponse({"benchmarks": load_all_benchmarks()})


async def api_labs_list(request: Request):
    images = _get_docker_images_set()
    running = _get_running_containers()
    labs = []
    for lab_id, spec in LAB_REGISTRY.items():
        c_name = spec["container"]
        labs.append({
            "id": lab_id,
            "name": spec["name"],
            "stack": spec["stack"],
            "category": spec["category"],
            "image": spec["image"],
            "installed": spec["image"] in images,
            "running": c_name in running,
            "status": running.get(c_name, "stopped"),
            "scan_url": spec["scan_url"],
            "scan_host": spec["scan_host"],
            "test_type": spec["test_type"],
            "passive": spec["passive"],
            "notes": spec["notes"],
        })
    # Also include local Python testbeds
    for lid, name, stack, url, port_note, passive, test_type in (
        ("mega_vulnlab", "VEXORA VulnLab", "Local Python Multi-Service Mock", "http://127.0.0.1:8888", "Built-in --lab (ports 8888/2121/2222).", "lab_passive_output.json", "full_l1_l2a"),
        ("nexuscorp", "NexusCorp Enterprise Lab", "Simulated Apache/PHP + 17 FP Traps", "http://172.19.0.1:9090", "Level 1 + 2A ground-truth lab (ports 9090/9091).", "nexuscorp_passive_output.json", "full_l1_l2a"),
    ):
        proc = _LOCAL_PY_PROCS.get(lid)
        is_up = bool(proc and proc.poll() is None)
        labs.append({
            "id": lid,
            "name": name,
            "stack": stack,
            "category": "LocalLab",
            "image": "local:python",
            "installed": True,
            "running": is_up,
            "status": f"Up (pid {proc.pid})" if is_up else "stopped",
            "scan_url": url,
            "scan_host": "127.0.0.1" if lid == "mega_vulnlab" else "172.19.0.1",
            "test_type": test_type,
            "passive": passive,
            "notes": port_note,
        })
    return JSONResponse({"labs": labs})


async def api_lab_start(request: Request):
    lab_id = request.path_params["lab_id"]
    if lab_id in ("mega_vulnlab", "nexuscorp"):
        proc = _LOCAL_PY_PROCS.get(lab_id)
        if proc and proc.poll() is None:
            return JSONResponse({"ok": True, "already_running": True, "pid": proc.pid})
        script = VULN_LAB_PY if lab_id == "mega_vulnlab" else ENTERPRISE_LAB_PY
        args = [sys.executable, str(script), "--host", "0.0.0.0"]
        if lab_id == "mega_vulnlab":
            args.extend(["--port", "8888"])
        else:
            args.extend(["--port", "9090", "--api-port", "9091"])
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _LOCAL_PY_PROCS[lab_id] = p
        return JSONResponse({"ok": True, "pid": p.pid})

    spec = LAB_REGISTRY.get(lab_id)
    if not spec:
        return JSONResponse({"ok": False, "error": "Unknown lab_id"}, status_code=404)
    _docker_cmd(["rm", "-f", spec["container"]], timeout=15)
    r = _docker_cmd(["run", "-d", "--name", spec["container"], *spec["docker_args"], spec["image"]], timeout=45)
    if r.returncode != 0:
        return JSONResponse({"ok": False, "error": r.stderr.strip() or "Failed to start container"}, status_code=500)
    if lab_id == "metasploitable2":
        time.sleep(2)
        _docker_cmd(["exec", "-d", spec["container"], "bash", "-c", "/bin/services.sh || true"], timeout=15)
    return JSONResponse({"ok": True, "container": spec["container"], "id": r.stdout.strip()[:12]})


async def api_lab_stop(request: Request):
    lab_id = request.path_params["lab_id"]
    if lab_id in ("mega_vulnlab", "nexuscorp"):
        proc = _LOCAL_PY_PROCS.pop(lab_id, None)
        if proc and proc.poll() is None:
            proc.terminate()
        return JSONResponse({"ok": True})
    spec = LAB_REGISTRY.get(lab_id)
    if not spec:
        return JSONResponse({"ok": False, "error": "Unknown lab_id"}, status_code=404)
    _docker_cmd(["rm", "-f", spec["container"]], timeout=15)
    return JSONResponse({"ok": True})


async def api_runs_stream(request: Request):
    try:
        last_seq = max(0, int(request.query_params.get("since", "0")))
    except (TypeError, ValueError):
        last_seq = 0

    async def event_gen():
        nonlocal last_seq
        yield f"event: status\ndata: {json.dumps(manager.snapshot())}\n\n"
        while True:
            if await request.is_disconnected():
                break
            batch = []
            with manager.lock:
                for entry in manager.logs:
                    if entry["seq"] > last_seq:
                        batch.append(entry)
                snap = {
                    "running": manager.running,
                    "active_stage": manager.active_stage,
                    "stages": dict(manager.stages),
                    "run_id": manager.current_run_id,
                    "exit_code": manager.exit_code,
                }
            if batch:
                for ev in batch:
                    last_seq = ev["seq"]
                    yield f"event: {ev['kind']}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"
                yield f"event: status\ndata: {json.dumps(snap)}\n\n"
            else:
                yield ": keepalive\n\n"
            await asyncio.sleep(0.45)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


routes = [
    Route("/", index_page),
    Route("/api/status", api_status),
    Route("/api/runs", api_runs_list),
    Route("/api/runs/start", api_runs_start, methods=["POST"]),
    Route("/api/runs/stop", api_runs_stop, methods=["POST"]),
    Route("/api/runs/stream", api_runs_stream),
    Route("/api/runs/{run_id}", api_run_detail),
    Route("/api/benchmarks", api_benchmarks),
    Route("/api/labs", api_labs_list),
    Route("/api/labs/{lab_id}/start", api_lab_start, methods=["POST"]),
    Route("/api/labs/{lab_id}/stop", api_lab_stop, methods=["POST"]),
    Mount("/static", app=StaticFiles(directory=str(UI_DIR)), name="static"),
]

class _NoCacheUIMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, must-revalidate"
        return response


app = Starlette(debug=False, routes=routes)
app.add_middleware(_NoCacheUIMiddleware)


if __name__ == "__main__":
    host = os.getenv("VEXORA_UI_HOST") or os.getenv("MEGA_UI_HOST", "127.0.0.1")
    port = int(os.getenv("VEXORA_UI_PORT") or os.getenv("MEGA_UI_PORT", "8050"))
    print(f"\n[VEXORA] Red-Team Command Center running at: http://{host}:{port}\n")
    uvicorn.run(app, host=host, port=port, log_level="warning")
