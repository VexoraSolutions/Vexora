"""
Agent_triage.py
===============
VEXORA Level 1: Intel & Triage Layer.
- Filters huge passive scanner JSON outputs.
- Extracts high-value targets, credentials, and defense loopholes.
- Converts raw data into a concise, actionable "Intel Brief" for Level 2 Recon Manager.
"""
import os
import json
import time
import uuid
import logging
from typing import Union
from pydantic import BaseModel, Field
from crewai import Agent, Task, Crew, Process
from mcp_client import get_llm, get_run_id
from triage_parser import parse_passive_scan


class TriageIntelBrief(BaseModel):
    executive_summary: str = Field(
        default="",
        description="1-2 concise sentences on the overall security posture and danger level.",
    )
    target_expansion: Union[str, list[str]] = Field(
        default_factory=list,
        description="List of discovered domains/SANs to feed into Subfinder and active scope.",
    )
    exposed_credentials_assessment: str = Field(
        default="",
        description="Analysis of discovered API keys and recommended immediate actions.",
    )
    web_defense_weaknesses: str = Field(
        default="",
        description="Specific weaknesses like CSP unsafe-inline or missing SRI to verify.",
    )
    recon_directives: list[str] = Field(
        default_factory=list,
        description="Actionable directives for Level 2 Recon agents (Nmap/WhatWeb/Subdomain/Web).",
    )


def _extract_json_response(text: str) -> dict:
    """Attempts to cleanly parse the first valid JSON object from LLM response."""
    text = str(text).strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch == "{":
            try:
                obj, _ = decoder.raw_decode(text, idx)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                continue
    return {"raw_analysis": text}


triage_agent = Agent(
    role="Threat Intelligence & Triage Specialist",
    goal="Synthesize passive security scan findings into an actionable Intel Brief for Level 2 Reconnaissance.",
    backstory=(
        "You are an elite cyber threat intelligence analyst operating at Level 1 of VEXORA. "
        "You receive pre-filtered passive scan evidence (exposed secrets, SSL SAN domains, CSP flaws). "
        "Your mission is to formulate an authoritative 'Intel Brief' that directs Level 2 Recon specialists "
        "(Nmap, WhatWeb, Subfinder) and Web Attack specialists. "
        "Base your analysis strictly on the provided evidence. Never invent targets or credentials."
    ),
    verbose=False,
    allow_delegation=False,
    llm=get_llm(temperature=0.1),
    max_iter=2,
    max_execution_time=300,
)


def run_triage_analysis(passive_input, run_id: str = "") -> dict:
    """
    Executes Level 1 Triage:
    1. Deterministically parses the passive scanner JSON.
    2. Runs Triage Agent to generate executive and tactical assessment.
    3. Returns the unified Intel Brief dictionary.
    """
    if not run_id:
        run_id = get_run_id() or f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"

    # Step 1: Deterministic Extraction
    parsed = parse_passive_scan(passive_input)

    # Step 2: Formulate LLM Prompt with compact evidence
    evidence = {
        "target": parsed["target"],
        "discovered_domains": parsed["discovered_domains"]["all_target_domains"],
        "exposed_secrets_count": parsed["counts"]["secrets_count"],
        "secrets_sample": [
            {"title": s["title"], "severity": s["severity"], "location": s["location"], "poc": s.get("poc")}
            for s in parsed["exposed_secrets"]
        ],
        "defense_profile": parsed["defense_profile"],
        "high_critical_findings": [f["title"] for f in parsed["high_critical_findings"]],
    }

    task_desc = (
        f"EVIDENCE FROM PASSIVE SCANNER:\n{json.dumps(evidence, ensure_ascii=False, indent=2)}\n\n"
        "TASK:\n"
        "Formulate a structured tactical Intel Brief for the Level 2 Reconnaissance Manager.\n"
        "Return ONLY a valid JSON object matching this schema:\n"
        "{\n"
        '  "executive_summary": "1-2 concise sentences on the overall security posture and danger level.",\n'
        '  "target_expansion": ["domain1.example", "domain2.example"],\n'
        '  "exposed_credentials_assessment": "Analysis of discovered API keys and recommended immediate actions.",\n'
        '  "web_defense_weaknesses": "Specific weaknesses like CSP unsafe-inline or missing SRI to exploit/verify.",\n'
        '  "recon_directives": ["Directive 1 for Nmap/WhatWeb/Subdomain agents", "Directive 2...", "Directive 3..."]\n'
        "}"
    )

    triage_task = Task(
        description=task_desc,
        expected_output="Valid JSON object containing the tactical Intel Brief.",
        agent=triage_agent,
        output_pydantic=TriageIntelBrief,
    )

    crew = Crew(agents=[triage_agent], tasks=[triage_task], process=Process.sequential)

    try:
        raw_output = crew.kickoff()
        if getattr(raw_output, "pydantic", None) is not None:
            llm_analysis = raw_output.pydantic.model_dump()
        else:
            llm_analysis = _extract_json_response(raw_output)
    except Exception as e:
        logging.error("Triage LLM synthesis error: %s", e)
        llm_analysis = {
            "error": str(e),
            "fallback_directives": [
                f"Enumerate primary domain: {parsed['target']['primary_domain']}",
                f"Enumerate SAN domains: {parsed['discovered_domains']['san_clean']}",
                "Investigate high-entropy secrets found in scripts",
            ]
        }

    # Step 3: Unified Intel Brief
    intel_brief = {
        "run_id": run_id,
        "status": "success",
        "target_info": parsed["target"],
        "discovered_domains": parsed["discovered_domains"],
        "exposed_secrets": parsed["exposed_secrets"],
        "defense_profile": parsed["defense_profile"],
        "high_critical_findings": parsed["high_critical_findings"],
        "tactical_analysis": llm_analysis,
        "counts": parsed["counts"],
    }

    # Save artifact locally if run_id is valid
    import re
    if re.fullmatch(r"[A-Za-z0-9_\-]+", str(run_id or "")):
        run_dir = os.path.expanduser(f"~/mega_runs/{run_id}")
        try:
            os.makedirs(run_dir, exist_ok=True)
            with open(os.path.join(run_dir, "intel_brief.json"), "w", encoding="utf-8") as f:
                json.dump(intel_brief, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logging.warning("Could not persist intel_brief to %s: %s", run_dir, e)
    else:
        logging.warning("Skipped persisting intel_brief due to invalid run_id: %r", run_id)

    return intel_brief


if __name__ == "__main__":
    sample_file = os.path.join(os.path.dirname(__file__), "mock_passive_output.json")
    print("--- Testing Agent_triage standalone ---")
    if os.path.exists(sample_file):
        # We can run pre-parsing test directly
        p = parse_passive_scan(sample_file)
        print(f"Loaded {sample_file} successfully.")
        print(f"Target: {p['target']['primary_domain']}")
        print(f"Found {len(p['exposed_secrets'])} secrets and {len(p['discovered_domains']['all_target_domains'])} domains.")
