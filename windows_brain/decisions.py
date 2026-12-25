"""
decisions.py — Decision Points
الـ LLM بياخد قرارات مركّزة بناءً على أدلة حقيقية (الـ artifacts).
الكود لسه مسؤول عن الأمان والتشغيل والحفظ.
"""
import json
import re
import logging
from crewai import Agent, Task, Crew, Process
from mcp_client import get_llm, call_kali_mcp_tool


def extract_json(text):
    """Parses the first valid JSON object from LLM output (handles prose/multiple braces)."""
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
    return {"raw": text, "parse_error": True}


def _load_artifact(run_id, filename):
    try:
        res = json.loads(call_kali_mcp_tool(
            "get_artifact", {"path": f"~/mega_runs/{run_id}/{filename}"}))
        if res.get("status") == "success":
            return res.get("data")
    except Exception:
        pass
    return None


def make_decision(stage, evidence, question, schema_hint):
    """الـ LLM بياخد قرار واحد مركّز بناءً على دليل حقيقي."""
    agent = Agent(
        role='Security Decision Maker',
        goal=f'Make ONE focused decision: {question}',
        backstory=(
            'You are an expert penetration tester. '
            'You are given REAL evidence as JSON. Base your decision ONLY on this evidence. '
            'Never invent data. Respond with ONLY valid JSON matching the schema.'
        ),
        llm=get_llm(temperature=0.2),
        verbose=False,
        allow_delegation=False,
        max_iter=2,
        max_execution_time=240,
    )
    task = Task(
        description=(
            f"EVIDENCE (real data):\n{json.dumps(evidence, ensure_ascii=False, indent=1)}\n\n"
            f"QUESTION: {question}\n"
            f"Respond with ONLY JSON matching: {schema_hint}"
        ),
        expected_output='Valid JSON only.',
        agent=agent,
    )
    try:
        crew = Crew(agents=[agent], tasks=[task], process=Process.sequential)
        raw = crew.kickoff()
        decision = extract_json(raw)
        logging.info("DECISION [%s] = %s", stage,
                    json.dumps(decision, ensure_ascii=False)[:400])
        return decision
    except Exception as e:
        logging.error("DECISION [%s] failed: %s", stage, e)
        return {"error": str(e)}


def decide_post_triage(run_id, intel_brief=None):
    """
    الـ LLM بيحلل الـ Intel Brief قبل بدء الـ Active Recon:
    1. يرتب أولويات الدومينات لـ Subfinder (الأساسي + الـ SANs).
    2. يحدد خطة التعامل مع الـ API Keys المسربة.
    3. يجهز توصيات هجوم الويب بناءً على ثغرات الـ CSP و غياب SRI.
    """
    if not intel_brief:
        import os
        local_path = os.path.expanduser(f"~/mega_runs/{run_id}/intel_brief.json")
        if os.path.exists(local_path):
            try:
                with open(local_path, "r", encoding="utf-8") as f:
                    intel_brief = json.load(f)
            except Exception:
                pass
        if not intel_brief:
            data = _load_artifact(run_id, "intel_brief.json")
            if data:
                intel_brief = data

    if not intel_brief:
        return {"skipped": True, "reason": "no intel brief"}

    evidence = {
        "target": intel_brief.get("target_info", {}),
        "discovered_domains": intel_brief.get("discovered_domains", {}).get("all_target_domains", []),
        "exposed_secrets_count": len(intel_brief.get("exposed_secrets", [])),
        "exposed_secrets": [
            {"title": s.get("title"), "severity": s.get("severity"), "location": s.get("location")}
            for s in intel_brief.get("exposed_secrets", [])
        ],
        "defense_profile": intel_brief.get("defense_profile", {}),
        "high_critical_count": len(intel_brief.get("high_critical_findings", [])),
    }

    return make_decision(
        stage="post_triage",
        evidence=evidence,
        question=(
            "Based on this Intel Brief, determine: 1) Which discovered domains have highest priority for Subfinder enumeration? "
            "2) What is the tactical plan for exposed credentials? 3) How should subsequent web attack agents leverage the CSP unsafe-inline flaw?"
        ),
        schema_hint=(
            '{"priority_domains": ["...", "..."], "subfinder_strategy": "...", '
            '"secrets_action_plan": "...", "web_attack_entry_points": "...", "immediate_focus": "..."}'
        ),
    )


def decide_after_subfinder(run_id):
    data = _load_artifact(run_id, "subfinder_summary.json")
    if not data or data.get("status") not in (None, "success"):
        return {"skipped": True, "reason": "no subfinder summary"}
    evidence = {
        "total_count": data.get("total_count", 0),
        "sensitive_count": data.get("sensitive_count", 0),
        "top_prefixes": data.get("top_prefixes", {}),
        "sample_sensitive": data.get("sensitive_findings", [])[:15],
    }
    return make_decision(
        stage="post_subfinder",
        evidence=evidence,
        question="Which subdomains are highest-priority for deeper investigation, and why?",
        schema_hint='{"priority_targets": ["...", "..."], "reasoning": "..."}',
    )


def decide_after_httpx(run_id):
    """بيختار أهم السيرفرات الشغالة فعلاً من نتايج httpx."""
    data = _load_artifact(run_id, "httpx_summary.json")
    if not data or data.get("status") != "success":
        return {"skipped": True, "reason": (data or {}).get("error") or "no httpx summary"}
    if not data.get("live_urls"):
        return {"skipped": True, "reason": "httpx found 0 live urls"}
    evidence = {
        "total_probed": data.get("probed_targets", data.get("total_targets", 0)),
        "live_count": data.get("live_count", 0),
        "live_urls": data.get("live_urls", [])[:20],
    }
    return make_decision(
        stage="post_httpx",
        evidence=evidence,
        question="Which live URLs are the highest-value web targets (admin panels, APIs, dev/staging apps) and why?",
        schema_hint='{"priority_live_urls": ["..."], "interesting_tech": ["..."], "reasoning": "..."}',
    )


def decide_after_nmap(run_id):
    data = _load_artifact(run_id, "nmap.json")
    if not data:
        return {"skipped": True, "reason": "no nmap artifact"}
    compact_ports = [
        {
            "port": p.get("port"),
            "service": p.get("service"),
            "product": p.get("product"),
            "version": p.get("version") or p.get("version_normalized") or "",
        }
        for p in data.get("open_ports", [])[:15]
    ]
    evidence = {"open_ports": compact_ports}
    return make_decision(
        stage="post_nmap",
        evidence=evidence,
        question="Rank the top 5 highest-risk services by attack risk and choose the single most dangerous one to focus on next.",
        schema_hint='{"ranking": [{"port": 0, "product": "...", "risk": "high|medium|low", "why": "..."}], "top_target": "..."}',
    )


def decide_after_katana(run_id):
    """بيربط روابط وبارامترات Katana بأنواع الثغرات (IDOR, SQLi, XSS, SSRF, LFI)."""
    data = _load_artifact(run_id, "katana_summary.json")
    if not data or data.get("status") != "success":
        return {"skipped": True, "reason": (data or {}).get("error") or "no katana summary"}
    evidence = {
        "target_url": data.get("target_url"),
        "targets_scanned": data.get("targets_scanned", []),
        "total_urls": data.get("total_urls", 0),
        "urls_with_params": data.get("urls_with_params", 0),
        "forms_count": data.get("forms_count", 0),
        "forms": data.get("forms", [])[:15],
        "unique_param_names": data.get("unique_param_names", [])[:30],
        "sample_params": data.get("sample_params", [])[:15],
        "js_files": data.get("js_files", [])[:10],
    }
    return make_decision(
        stage="post_katana",
        evidence=evidence,
        question=(
            "Map the discovered URLs, forms, and parameters to likely Web Attack vectors "
            "(IDOR, SQLi, XSS, SSRF, LFI/Path Traversal, Command Injection)."
        ),
        schema_hint=(
            '{"idor_candidates": ["..."], "sqli_candidates": ["..."], "xss_candidates": ["..."], '
            '"ssrf_lfi_candidates": ["..."], "priority_rationale": "..."}'
        ),
    )


def decide_after_dirsearch(run_id):
    """بيرتب المسارات المخفية والملفات الحساسة المكتشفة بـ dirsearch."""
    data = _load_artifact(run_id, "dirsearch_summary.json")
    if not data or data.get("status") != "success":
        return {"skipped": True, "reason": (data or {}).get("error") or "no dirsearch summary"}
    evidence = {
        "target_url": data.get("target_url"),
        "total_paths": data.get("total_paths", 0),
        "interesting_count": data.get("interesting_count", 0),
        "interesting_paths": data.get("interesting_paths", [])[:20],
        "sensitive_paths": data.get("sensitive_paths", [])[:15],
    }
    return make_decision(
        stage="post_dirsearch",
        evidence=evidence,
        question="Which hidden paths indicate Sensitive Data Exposure or Privilege Escalation / Admin access?",
        schema_hint='{"critical_paths": [{"path": "...", "risk": "...", "next_check": "..."}], "summary": "..."}',
    )


def decide_after_secretfinder(run_id):
    """بيحلل الأسرار والتوكنز المستخرجة من JS ويقترح استغلالها (JWT / Auth / API)."""
    data = _load_artifact(run_id, "secrets_summary.json")
    if not data or data.get("status") != "success":
        return {"skipped": True, "reason": (data or {}).get("error") or "no secretfinder summary"}
    if not data.get("secrets"):
        return {"skipped": True, "reason": "secretfinder found 0 secrets"}
    evidence = {
        "target_url": data.get("target_url"),
        "secrets_count": data.get("secrets_count", 0),
        "secret_types": data.get("secret_types", {}),
        "secrets": data.get("secrets", [])[:15],
    }
    return make_decision(
        stage="post_secretfinder",
        evidence=evidence,
        question="How can these exposed JS secrets/tokens be used for Auth Bypass, JWT testing, or Privilege Escalation?",
        schema_hint='{"exploitable_secrets": [{"type": "...", "action": "..."}], "auth_impact": "..."}',
    )


def decide_after_recon(run_id):
    """بيجمع كل نتائج الـ Recon (Nmap + WhatWeb + httpx + Katana + dirsearch + SecretFinder + Triage) لبناء خطة الهجوم الكاملة."""
    import os
    subfinder = _load_artifact(run_id, "subfinder_summary.json") or {}
    nmap = _load_artifact(run_id, "nmap.json") or {}
    web = _load_artifact(run_id, "whatweb.json") or {}
    httpx = _load_artifact(run_id, "httpx_summary.json") or {}
    katana = _load_artifact(run_id, "katana_summary.json") or {}
    dirsearch = _load_artifact(run_id, "dirsearch_summary.json") or {}
    secrets = _load_artifact(run_id, "secrets_summary.json") or {}

    brief = {}
    brief_path = os.path.expanduser(f"~/mega_runs/{run_id}/intel_brief.json")
    if os.path.exists(brief_path):
        try:
            with open(brief_path, "r", encoding="utf-8") as f:
                brief = json.load(f)
        except Exception:
            pass

    evidence = {
        "subdomains_total": subfinder.get("total_count", 0) if subfinder.get("status") == "success" else 0,
        "sensitive_subdomains_sample": subfinder.get("sensitive_findings", [])[:10] if subfinder.get("status") == "success" else [],
        "services": [
            {"port": p.get("port"), "product": p.get("product"),
             "version": p.get("version_normalized"), "known": p.get("version_known")}
            for p in nmap.get("open_ports", [])
        ],
        "web_technologies": web.get("web_technologies", []),
        "live_urls_count": httpx.get("live_count", 0) if httpx.get("status") == "success" else 0,
        "live_urls_sample": [u.get("url") for u in httpx.get("live_urls", [])[:10]] if httpx.get("status") == "success" else [],
        "katana_params": katana.get("unique_param_names", [])[:25] if katana.get("status") == "success" else [],
        "katana_forms_count": katana.get("forms_count", 0) if katana.get("status") == "success" else 0,
        "katana_forms_sample": katana.get("forms", [])[:10] if katana.get("status") == "success" else [],
        "hidden_sensitive_paths": dirsearch.get("sensitive_paths", [])[:10] if dirsearch.get("status") == "success" else [],
        "js_secrets_count": secrets.get("secrets_count", 0) if secrets.get("status") == "success" else 0,
        "js_secret_types": secrets.get("secret_types", {}) if secrets.get("status") == "success" else {},
        "passive_csp_unsafe_inline": brief.get("defense_profile", {}).get("csp", {}).get("allows_unsafe_inline", False),
    }
    return make_decision(
        stage="post_recon",
        evidence=evidence,
        question=(
            "Synthesize all infrastructure and web recon evidence to determine: "
            "1) The easiest overall attack path, and 2) The top priority targets for the Web Attack Manager "
            "(IDOR, SQLi, XSS, LFI, SSRF, Auth/JWT)."
        ),
        schema_hint=(
            '{"attack_path": "...", "web_attack_priorities": [{"vuln_class": "...", "target": "...", "why": "..."}], '
            '"rationale": "..."}'
        ),
    )