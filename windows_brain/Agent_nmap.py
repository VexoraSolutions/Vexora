"""
Agent_nmap.py
=======
وكيل Nmap كـ Module قابل للاستيراد.
- بيعرّف الأداة والوكيل فقط (مش بيشغّل أي حاجة عند الاستيراد).
- التشغيل التجريبي لوحده موجود جوه if __name__ == "__main__".
"""
import json
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from mcp_client import call_kali_mcp_tool, get_llm, get_run_id, get_active_host


@tool("Nmap Scanner Tool", result_as_answer=True)
def nmap_scanner_tool(target: str) -> str:
    """
    Use this tool to scan a target IP or hostname using Nmap.
    Pass the EXACT hostname or IP provided in the task verbatim (never resolve or invent an IP).
    Returns a JSON string containing open ports.
    """
    expected_host = get_active_host()
    clean_target = expected_host if expected_host else (target or "").strip()
    print(f"\n[⚡ NMAP] Scanning: {clean_target} (run_id={get_run_id() or 'auto'})...")
    result = call_kali_mcp_tool("get_service_inventory",
                                {"target": clean_target, "run_id": get_run_id()})
    try:
        parsed = json.loads(result)
        if parsed.get("status") != "success":
            print(f"[❌ NMAP] Failed ({parsed.get('status')}): {parsed.get('error', 'unknown error')}")
        else:
            print(f"[✅ NMAP] Done (open_ports={len(parsed.get('open_ports', []))}).")
    except Exception:
        print("[✅ NMAP] Done.")
    return result


nmap_agent = Agent(
    role='Nmap Reconnaissance Specialist',
    goal='Identify open ports and running services on the target {target} safely.',
    backstory=(
        'You are an expert network scanner working in an authorized lab. '
        'You MUST call the "Nmap Scanner Tool" EXACTLY ONCE passing {target} verbatim. '
        'NEVER convert a hostname into an IP address or invent any IP. '
        'Wait for the JSON response and return it. Do not guess or retry.'
    ),
    verbose=True,
    allow_delegation=False,
    llm=get_llm(),
    tools=[nmap_scanner_tool],
    max_iter=3,
    max_execution_time=300
)


# =========================================================
# تشغيل تجريبي لوحده (مش بيشتغل عند الاستيراد)
# =========================================================
if __name__ == "__main__":
    demo_task = Task(
        description='Scan the target {target} using your tool, then report the exact open ports found in the JSON.',
        expected_output='A clean summary of the real open ports returned by the tool.',
        agent=nmap_agent
    )
    demo_crew = Crew(agents=[nmap_agent], tasks=[demo_task], process=Process.sequential)
    print("--- Nmap Agent standalone test ---")
    print(demo_crew.kickoff(inputs={'target': '127.0.0.1'}))