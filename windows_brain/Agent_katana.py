"""
Agent_katana.py — URL Crawler Agent
يزحف على النطاقات الشغالة ويستخرج الروابط والبارامترات والنماذج وملفات JS.
"""
import json
import time
import uuid
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from mcp_client import call_kali_mcp_tool, get_llm, get_run_id, get_priority_web_targets


@tool("Katana Crawler Tool", result_as_answer=True)
def katana_crawler_tool(target_url: str) -> str:
    """
    يزحف على نطاق شغال ويستخرج الروابط والبارامترات والنماذج.
    المدخل: رابط شغال (URL) مثل http://172.17.0.2 أو https://civo.com.
    """
    current_run_id = get_run_id() or f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    extra_targets = [
        u for u in get_priority_web_targets()
        if u.rstrip("/") != (target_url or "").strip().rstrip("/")
    ]
    print(f"\n[⚡ KATANA] Crawling: {target_url} (+{len(extra_targets)} priority vhosts, run_id={current_run_id})...")
    args = {
        "target_url": target_url,
        "run_id": current_run_id,
        "depth": 2,
    }
    if extra_targets:
        args["extra_targets"] = extra_targets
    result = call_kali_mcp_tool("crawl_target_urls", args)
    try:
        parsed = json.loads(result)
        if parsed.get("status") != "success":
            print(f"[❌ KATANA] Failed ({parsed.get('status')}): {parsed.get('error', 'unknown error')}")
        else:
            print(
                f"[✅ KATANA] Done (total_urls={parsed.get('total_urls', 0)}, "
                f"with_params={parsed.get('urls_with_params', 0)}, forms={parsed.get('forms_count', 0)})."
            )
    except Exception:
        print("[✅ KATANA] Done.")
    return result


katana_agent = Agent(
    role="URL Crawler Specialist",
    goal="Extract all URLs, query parameters, forms, and JS endpoints from live targets.",
    backstory=(
        "You are a web crawling expert. "
        'You MUST call the "Katana Crawler Tool" EXACTLY ONCE with the target URL. '
        'If the tool returns status != "success" (such as failed, timeout, or not_installed), '
        "report the exact status and error message — do not claim no URLs exist. "
        'When status is "success", report the total URLs discovered, how many have parameters, '
        "unique parameter names, and forms count, prioritizing URLs with parameters (injection points). "
        "Do not guess or invent URLs."
    ),
    verbose=True,
    allow_delegation=False,
    llm=get_llm(),
    tools=[katana_crawler_tool],
    max_iter=3,
    max_execution_time=600,
)


if __name__ == "__main__":
    demo_task = Task(
        description="Crawl {target} and extract URLs with parameters.",
        expected_output="Summary of discovered URLs and parameters.",
        agent=katana_agent,
    )
    demo_crew = Crew(agents=[katana_agent], tasks=[demo_task], process=Process.sequential)
    print(demo_crew.kickoff(inputs={"target": "http://172.17.0.2"}))
