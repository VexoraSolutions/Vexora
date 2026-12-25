import json
import time
import uuid
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from mcp_client import call_kali_mcp_tool, get_llm, get_run_id


@tool("Subfinder Subdomain Tool", result_as_answer=True)
def subfinder_scanner_tool(target: str) -> str:
    """
    Discover subdomains for a target domain using Subfinder.
    Returns a smart summary with:
      - total_count (full count)
      - sensitive_findings (important ones)
      - full_data_path (where ALL subdomains are saved)
      - run_id (unique engagement identifier)
    """
    current_run_id = get_run_id() or f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    print(f"\n[⚡ SUBFINDER] Enumerating: {target} (run_id={current_run_id})...")
    result = call_kali_mcp_tool("get_subdomains",
                                {"target": target, "run_id": current_run_id})
    try:
        parsed = json.loads(result)
        if parsed.get("status") != "success":
            print(f"[❌ SUBFINDER] Failed ({parsed.get('status')}): {parsed.get('error', 'unknown error')}")
        else:
            print(f"[✅ SUBFINDER] Done (total={parsed.get('total_count', 0)}, sensitive={parsed.get('sensitive_count', 0)}).")
    except Exception:
        print("[✅ SUBFINDER] Done.")
    return result


@tool("Subdomain Batch Reader")
def subdomain_batch_reader(full_data_path: str, offset: int = 0, limit: int = 50) -> str:
    """
    Fetch a batch of subdomains from the full data file on Kali.
    Use this to retrieve MORE subdomains beyond the initial sensitive ones.
    Returns: {total, offset, returned, has_more, subdomains: [...]}.
    """
    print(f"\n[⚡ BATCH] Fetching from {full_data_path} (offset={offset}, limit={limit})...")
    result = call_kali_mcp_tool(
        "get_subdomain_batch",
        {"path": full_data_path, "offset": offset, "limit": limit}
    )
    print(f"[✅ BATCH] Done.")
    return result


local_llm = get_llm()

subdomain_agent = Agent(
    role='Subdomain Enumeration Specialist',
    goal=(
        'Discover and analyze subdomains for {target}, '
        'identifying sensitive findings and enabling full data retrieval.'
    ),
    backstory=(
        "You are a meticulous subdomain enumeration expert. "
        "You MUST call the Subfinder Subdomain Tool EXACTLY ONCE. "
        "The tool returns a SMART SUMMARY:\n"
        "  - total_count: full count of subdomains (e.g., 386)\n"
        "  - sensitive_count / sensitive_findings: the important ones\n"
        "  - top_prefixes: naming patterns\n"
        "  - full_data_path: where ALL subdomains are saved on Kali\n"
        "  - run_id: engagement ID\n\n"
        "Report these EXACTLY. The full data is preserved at full_data_path "
        "and can be retrieved later via the Subdomain Batch Reader tool. "
        "NEVER invent subdomains. Report only what the tool returns."
    ),
    verbose=True,
    allow_delegation=False,
    llm=local_llm,
    tools=[subfinder_scanner_tool, subdomain_batch_reader],
    max_iter=3,
    max_execution_time=200
)

subdomain_task = Task(
    description=(
        "Enumerate subdomains for {target}. "
        "Call the Subfinder Subdomain Tool ONCE. "
        "Report: total_count, sensitive_count, sensitive_findings, "
        "top_prefixes, full_data_path, run_id, next_step. "
        "NEVER invent any subdomain."
    ),
    expected_output=(
        "A structured report with total_count, sensitive findings, "
        "top prefixes, full_data_path, run_id, and next_step recommendation."
    ),
    agent=subdomain_agent
)

subdomain_crew = Crew(
    agents=[subdomain_agent],
    tasks=[subdomain_task],
    process=Process.sequential
)

if __name__ == "__main__":
    result = subdomain_crew.kickoff(inputs={'target': 'example.com'})
    print("\n=== FINAL SUBDOMAIN REPORT ===")
    print(result)