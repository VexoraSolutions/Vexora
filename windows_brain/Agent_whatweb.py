"""
Agent_whatweb.py
==========
وكيل WhatWeb كـ Module قابل للاستيراد.
- بيعرّف الأداة والوكيل فقط (مش بيشغّل أي حاجة عند الاستيراد).
- التشغيل التجريبي لوحده موجود جوه if __name__ == "__main__".
"""
import json
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from mcp_client import call_kali_mcp_tool, get_llm, get_run_id


@tool("WhatWeb Scanner Tool", result_as_answer=True)
def whatweb_scanner_tool(target: str) -> str:
    """
    Use this tool to scan a target URL or IP using WhatWeb.
    Returns JSON with detected web technologies ('web_fingerprints').
    Always use this tool before reporting web technologies. Do not guess.
    """
    print(f"\n[⚡ WHATWEB] Fingerprinting: {target} (run_id={get_run_id() or 'auto'})...")
    result = call_kali_mcp_tool("get_web_technologies",
                                {"target": target, "run_id": get_run_id()})
    try:
        parsed = json.loads(result)
        if parsed.get("status") != "success":
            print(f"[❌ WHATWEB] Failed ({parsed.get('status')}): {parsed.get('error', 'unknown error')}")
        else:
            print(f"[✅ WHATWEB] Done (technologies={len(parsed.get('web_fingerprints', []))}).")
    except Exception:
        print("[✅ WHATWEB] Done.")
    return result


whatweb_agent = Agent(
    role='Web Technology Fingerprinting Specialist',
    goal='Identify web technologies, frameworks, and server details on the target {target} safely.',
    backstory=(
        'You are an expert web reconnaissance specialist working in an authorized lab. '
        'You MUST call the "WhatWeb Scanner Tool" EXACTLY ONCE with the target URL. '
        'Read the JSON response and report only what is actually detected. '
        'Do not guess or retry.'
    ),
    verbose=True,
    allow_delegation=False,
    llm=get_llm(),
    tools=[whatweb_scanner_tool],
    max_iter=3,
    max_execution_time=180
)


# =========================================================
# تشغيل تجريبي لوحده (مش بيشتغل عند الاستيراد)
# =========================================================
if __name__ == "__main__":
    demo_task = Task(
        description='Scan the target {target} using your tool, then report the exact web technologies found.',
        expected_output='A clean summary of real web technologies and server fingerprints detected.',
        agent=whatweb_agent
    )
    demo_crew = Crew(agents=[whatweb_agent], tasks=[demo_task], process=Process.sequential)
    print("--- WhatWeb Agent standalone test ---")
    print(demo_crew.kickoff(inputs={'target': 'http://127.0.0.1:8080'}))