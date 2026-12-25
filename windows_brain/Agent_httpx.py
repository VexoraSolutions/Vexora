"""
Agent_httpx.py — Liveness Probe Agent
يفحص أي النطاقات/الروابط المكتشفة شغالة فعلاً باستخدام httpx على Kali.
"""
import json
import os
import time
import uuid
from typing import Optional
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from mcp_client import call_kali_mcp_tool, get_llm, get_run_id


def _parse_targets_arg(targets) -> list:
    if not targets:
        return []
    if isinstance(targets, list):
        return [str(t).strip() for t in targets if t and str(t).strip()]
    if isinstance(targets, str):
        raw = targets.strip()
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, list):
                return [str(t).strip() for t in loaded if t and str(t).strip()]
            if isinstance(loaded, str) and loaded.strip():
                return [loaded.strip()]
        except Exception:
            pass
        return [part.strip() for part in raw.replace(",", "\n").splitlines() if part.strip()]
    return []


@tool("httpx Liveness Tool", result_as_answer=True)
def httpx_liveness_tool(
    targets: Optional[list[str]] = None,
    file_path: Optional[str] = None,
    max_targets: int = 50,
    from_subfinder: bool = False,
) -> str:
    """
    Checks which subdomains/URLs are alive using httpx on Kali.
    Pass ONE of:
      - file_path: path to a text/JSON file containing targets (PREFERRED for large lists).
      - targets: a list of domain/URL strings.
      - from_subfinder=True: automatically probe sensitive subdomains saved by Subfinder on Kali for current run_id.
    Optional: max_targets (int) to limit how many targets are probed (default 50).
    """
    current_run_id = get_run_id() or f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    target_list = []

    if file_path:
        expanded_path = os.path.expanduser(file_path)
        if os.path.isfile(expanded_path):
            with open(expanded_path, "r", encoding="utf-8") as f:
                content = f.read().strip()
            if expanded_path.lower().endswith(".json"):
                try:
                    loaded = json.loads(content)
                    if isinstance(loaded, list):
                        target_list = [str(x).strip() for x in loaded if x and str(x).strip()]
                except Exception:
                    target_list = []
            else:
                target_list = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")]
        else:
            # Try reading from Kali via get_artifact if it's a Kali path
            try:
                art = json.loads(call_kali_mcp_tool("get_artifact", {"path": file_path}))
            except Exception:
                art = {}
            if art.get("status") == "success" and isinstance(art.get("data"), list):
                target_list = [str(x).strip() for x in art["data"] if x and str(x).strip()]
            elif not from_subfinder:
                return json.dumps({"status": "failed", "error": f"File not found: {file_path}"})
    elif targets:
        target_list = _parse_targets_arg(targets)

    target_list = list(dict.fromkeys(t for t in target_list if t))
    if max_targets > 0 and target_list:
        target_list = target_list[:max_targets]

    if not target_list and not from_subfinder:
        return json.dumps({"status": "failed", "error": "No targets provided."})

    print(f"\n[⚡ HTTPX] Probing {len(target_list) or 'subfinder_sensitive'} targets (run_id={current_run_id})...")
    result = call_kali_mcp_tool("check_urls_liveness", {
        "targets": target_list,
        "run_id": current_run_id,
        "from_subfinder": from_subfinder,
        "max_targets": max_targets if max_targets > 0 else 50,
    })
    try:
        parsed = json.loads(result)
        if parsed.get("status") != "success":
            print(f"[❌ HTTPX] Failed ({parsed.get('status')}): {parsed.get('error', 'unknown error')}")
        else:
            print(f"[✅ HTTPX] Done (live_count={parsed.get('live_count', 0)}/{parsed.get('probed_targets', 0)}).")
    except Exception:
        print("[✅ HTTPX] Done.")
    return result if isinstance(result, str) else json.dumps(result)


httpx_agent = Agent(
    role="Liveness Probe Specialist",
    goal="Determine which discovered subdomains and URLs are actually alive and responding.",
    backstory=(
        "You are a network reconnaissance expert. "
        'You MUST call the "httpx Liveness Tool" EXACTLY ONCE. '
        "If given a file path, pass it via `file_path` (do NOT list the domains). "
        "If instructed to probe from subfinder, pass `from_subfinder=True`. "
        "If given a list of domains, pass them via `targets`. "
        "Report only what the tool returns and never invent live URLs."
    ),
    verbose=True,
    allow_delegation=False,
    llm=get_llm(),
    tools=[httpx_liveness_tool],
    max_iter=3,
    max_execution_time=600,
)


if __name__ == "__main__":
    sample_file = "httpx/standard.com.txt" if os.path.isfile("httpx/standard.com.txt") else "standard.com.txt"
    if os.path.isfile(sample_file):
        with open(sample_file, "r", encoding="utf-8") as f:
            demo_targets = [line.strip() for line in f if line.strip() and not line.startswith("#")][:20]
    else:
        demo_targets = ["https://civo.com", "http://172.17.0.2"]

    demo_task = Task(
        description=f"Check which of these targets are alive: {json.dumps(demo_targets)}",
        expected_output="JSON summary of all live targets.",
        agent=httpx_agent,
    )
    demo_crew = Crew(agents=[httpx_agent], tasks=[demo_task], process=Process.sequential)
    print(demo_crew.kickoff(inputs={}))
