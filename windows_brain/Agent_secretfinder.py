"""
Agent_secretfinder.py — JS Secrets Analyst Agent
يحلل ملفات JavaScript على الهدف الشغال ويستخرج منها الأسرار والمفاتيح والتوكنز.
"""
import json
import time
import uuid
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from mcp_client import call_kali_mcp_tool, get_llm, get_run_id, get_priority_web_targets


@tool("SecretFinder Tool", result_as_answer=True)
def secretfinder_tool(target_url: str) -> str:
    """
    يحلل ملفات JS على نطاق شغال ويطلع الأسرار والمفاتيح.
    المدخل: رابط شغال (URL) مثل http://172.17.0.2 أو https://civo.com.
    """
    current_run_id = get_run_id() or f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    extra_targets = [
        u for u in get_priority_web_targets()
        if u.rstrip("/") != (target_url or "").strip().rstrip("/")
    ]
    print(f"\n[⚡ SECRETSCANNER] Scanning: {target_url} (+{len(extra_targets)} priority vhosts, run_id={current_run_id})...")
    args = {
        "target_url": target_url,
        "run_id": current_run_id,
    }
    if extra_targets:
        args["extra_targets"] = extra_targets
    result = call_kali_mcp_tool("find_js_secrets", args)
    try:
        parsed = json.loads(result)
        if parsed.get("status") != "success":
            print(f"[❌ SECRETSCANNER] Failed ({parsed.get('status')}): {parsed.get('error', 'unknown error')}")
        else:
            noise = parsed.get("filtered_noise_count", 0)
            print(f"[✅ SECRETSCANNER] Done (secrets_count={parsed.get('secrets_count', 0)}, noise_filtered={noise}).")
    except Exception:
        print("[✅ SECRETSCANNER] Done.")
    return result


secretfinder_agent = Agent(
    role="JS Secrets Analyst",
    goal="Extract exposed secrets (API keys, JWTs, tokens, credentials) from JavaScript files.",
    backstory=(
        "You are a secrets detection expert. "
        'You MUST call the "SecretFinder Tool" EXACTLY ONCE with the target URL. '
        'If the tool returns status != "success" (such as failed, timeout, or not_installed), '
        "report the exact status and error message — do NOT claim that no secrets were found. "
        'When status is "success", report only the secrets actually discovered, '
        "classify each secret by type (API key, JWT/token, password), and never guess or invent secrets."
    ),
    verbose=True,
    allow_delegation=False,
    llm=get_llm(),
    tools=[secretfinder_tool],
    max_iter=3,
    max_execution_time=300,
)


if __name__ == "__main__":
    demo_task = Task(
        description="Scan {target} for exposed secrets in JS files.",
        expected_output="List of discovered secrets with their types.",
        agent=secretfinder_agent,
    )
    demo_crew = Crew(agents=[secretfinder_agent], tasks=[demo_task], process=Process.sequential)
    print(demo_crew.kickoff(inputs={"target": "http://172.17.0.2"}))
