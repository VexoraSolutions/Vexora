"""
Agent_dirsearch.py — Directory & Hidden Path Discovery Agent
يكتشف المسارات المخفية والملفات الحساسة (.git, .env, /admin, /backup) على الروابط الشغالة.
"""
import json
import time
import uuid
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from mcp_client import call_kali_mcp_tool, get_llm, get_run_id, get_priority_web_targets


@tool("DirSearch Tool", result_as_answer=True)
def dirsearch_tool(target_url: str) -> str:
    """
    Discover hidden paths and sensitive files on a live target URL (e.g., http://172.17.0.2).
    Returns JSON summary with total_paths, interesting_paths, and sensitive_paths.
    """
    current_run_id = get_run_id() or f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    extra_targets = [
        u for u in get_priority_web_targets()
        if u.rstrip("/") != (target_url or "").strip().rstrip("/")
    ]
    print(f"\n[⚡ DIRSEARCH] Scanning: {target_url} (+{len(extra_targets)} priority vhosts, run_id={current_run_id})...")
    args = {
        "target_url": target_url,
        "run_id": current_run_id,
    }
    if extra_targets:
        args["extra_targets"] = extra_targets
    result = call_kali_mcp_tool("discover_hidden_paths", args)
    try:
        parsed = json.loads(result)
        if parsed.get("status") != "success":
            print(f"[❌ DIRSEARCH] Failed ({parsed.get('status')}): {parsed.get('error', 'unknown error')}")
        else:
            print(f"[✅ DIRSEARCH] Done (interesting={parsed.get('interesting_count', 0)}/{parsed.get('total_paths', 0)}).")
    except Exception:
        print("[✅ DIRSEARCH] Done.")
    return result


dirsearch_agent = Agent(
    role="Directory Discovery Specialist",
    goal="Discover hidden paths, admin panels, and sensitive exposed files on live targets.",
    backstory=(
        "You are a web reconnaissance expert working in an authorized lab. "
        'You MUST call the "DirSearch Tool" EXACTLY ONCE with the target URL. '
        'If the tool returns status != "success" (such as failed, timeout, or not_installed), '
        "report the exact status and error message — do NOT claim no paths were found. "
        'When status is "success", report only the paths actually discovered, '
        "prioritizing sensitive paths like /admin, .git, .env, /backup, and config files. "
        "Do not guess or invent paths."
    ),
    verbose=True,
    allow_delegation=False,
    llm=get_llm(),
    tools=[dirsearch_tool],
    max_iter=3,
    max_execution_time=600,
)


if __name__ == "__main__":
    demo_task = Task(
        description="Discover hidden paths on {target}",
        expected_output="List of interesting discovered paths.",
        agent=dirsearch_agent,
    )
    demo_crew = Crew(agents=[dirsearch_agent], tasks=[demo_task], process=Process.sequential)
    print(demo_crew.kickoff(inputs={"target": "http://172.17.0.2"}))
