"""
recon_manager.py — Deterministic Recon Orchestrator (Windows)
- run_id موحّد لكل الـ engagement
- Level 1: Triage Agent (Intel Brief من مخرجات الباسيف)
- Level 2 (8 Agents): Subfinder -> Nmap -> WhatWeb -> httpx -> Katana -> dirsearch -> SecretFinder
- Decision Points عبر LLM بعد كل مرحلة + خريطة هجوم حتمية للـ Web Attack Manager
- الدمج الحتمي (recon_merge.py) → unified_recon.json + graph_seed لـ Neo4j (Layer 3)
"""
import os
import json
import time
import uuid
import logging

from crewai import Task, Crew, Process
from mcp_client import (
    call_kali_mcp_tool,
    set_run_id,
    set_active_host,
    set_priority_web_targets,
)
from Agent_nmap import nmap_agent
from Agent_whatweb import whatweb_agent
from Agent_subdomain import subdomain_agent
from Agent_httpx import httpx_agent
from Agent_katana import katana_agent
from Agent_dirsearch import dirsearch_agent
from Agent_secretfinder import secretfinder_agent
from recon_merge import build_unified_recon, save_unified


def preflight_llm():
    """فحص سريع للـ LLM قبل تشغيل الوكلاء — لو VRAM مليان نوقف بدري برسالة واضحة."""
    from mcp_client import get_llm
    try:
        get_llm().call([{"role": "user", "content": "ping"}])
        logging.info("LLM preflight OK")
    except Exception as e:
        logging.error("LLM preflight FAILED: %s", e)
        raise SystemExit(f"❌ LLM مش قادر يشتغل (VRAM مليان؟). الحل: فضّي الذاكرة أو استخدم 3b.\n{e}")


def setup_logging(run_id: str) -> str:
    log_dir = os.path.expanduser(f"~/mega_runs/{run_id}")
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, "crew.log")
    logging.basicConfig(
        filename=log_path, level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        force=True,
    )
    return log_path


def build_scope(manual_override: dict = None, intel_brief: dict = None) -> dict:
    """
    بتبني الـ Scope بمرونة كاملة:
    1. القيم الافتراضية للتجارب اليدوية واللاب الداخلي ثابتة (civo.com و 172.17.0.2).
    2. لو فيه Intel Brief من Level 1، بنحتفظ بالنطاقات المكتشفة والـ Secrets في التقرير والـ Graph Seed.
    3. لو مررت manual_override، بيطبق أي أهداف جديدة تطلبها.
    """
    scope = {
        "run_id": f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}",
        "passive_domain": "civo.com",      # الدومين المعتمد للفحص (Subfinder)
        "active_host": "172.17.0.2",       # سيرفر اللاب الداخلي (Nmap)
        "active_url": "http://172.17.0.2", # رابط الويب (WhatWeb / Katana / dirsearch / SecretFinder)
        "discovered_sans": [],
    }

    if intel_brief:
        discovered = intel_brief.get("discovered_domains", {})
        scope["discovered_sans"] = discovered.get("san_clean", [])

    if manual_override:
        scope.update(manual_override)

    return scope


def run_specialist(agent, name, description, expected, target: str = "") -> dict:
    logging.info("START %s target=%s", name, target)
    task = Task(description=description, expected_output=expected, agent=agent)
    crew = Crew(agents=[agent], tasks=[task], process=Process.sequential)
    try:
        inputs = {"target": target} if target else {}
        crew.kickoff(inputs=inputs)
        logging.info("DONE %s", name)
        return {"stage": name, "status": "ran"}
    except Exception as e:
        logging.error("FAILED %s: %s", name, e)
        return {"stage": name, "status": "failed", "error": str(e)}


def fetch_artifact(run_id: str, filename: str) -> dict:
    path = f"~/mega_runs/{run_id}/{filename}"
    try:
        return json.loads(call_kali_mcp_tool("get_artifact", {"path": path}))
    except Exception as e:
        return {"status": "failed", "error": str(e)}


def _prepare_httpx_targets(
    run_id: str,
    scope: dict,
    max_targets: int = 50,
    priority_targets: list | None = None,
) -> str:
    """
    يجهز ملف أهداف httpx على Windows من:
      1) active_url
      2) النطاقات المحلية المكتشفة في الـ SSL SAN (مثل *.megalab.local) على نفس بورت اللاب
      3) توصيات decide_after_subfinder (priority_targets) بشرط وجودها في نطاق الدومين/النتايج
      4) نتايج Subfinder الحساسة + الدومين الأساسي
    عشان نمرر مسار الملف لـ httpx_agent بدل ما نغرق الـ LLM بـ 50 رابط.
    """
    from urllib.parse import urlparse
    targets = []
    active_url = (scope.get("active_url") or "").strip()
    if active_url:
        targets.append(active_url)

    # أضف أي SAN domains محلية (مثل megalab.local) بنفس scheme/port بتاع اللاب
    parsed_active = urlparse(active_url) if active_url else None
    scheme = (parsed_active.scheme if parsed_active and parsed_active.scheme else "http")
    port_suffix = f":{parsed_active.port}" if parsed_active and parsed_active.port else ""
    for san in scope.get("discovered_sans", []):
        san_clean = str(san).strip().lower()
        if san_clean.endswith(".local"):
            targets.append(f"{scheme}://{san_clean}{port_suffix}")

    subfinder_sens_list = []
    passive_dom = (scope.get("passive_domain") or "").strip().lower()
    if passive_dom:
        sens = fetch_artifact(run_id, "subfinder_sensitive.json")
        if sens.get("status") == "success" and isinstance(sens.get("data"), list):
            subfinder_sens_list = sens["data"]
        else:
            sub_sum = fetch_artifact(run_id, "subfinder_summary.json")
            if sub_sum.get("status") == "success" and isinstance(sub_sum.get("data"), dict):
                subfinder_sens_list = sub_sum["data"].get("sensitive_findings", [])

        # أولويات LLM من decide_after_subfinder تأتي أولاً بشرط عدم هلوسة دومينات خارجية
        known_set = {str(s).strip().lower() for s in subfinder_sens_list if s}
        for pt in (priority_targets or []):
            pt_clean = str(pt).strip().lower()
            if pt_clean and (pt_clean in known_set or pt_clean == passive_dom or pt_clean.endswith("." + passive_dom)):
                targets.append(pt_clean)

        targets.extend(subfinder_sens_list)
        targets.append(scope["passive_domain"])

    deduped = list(dict.fromkeys(str(t).strip() for t in targets if t and str(t).strip()))[:max_targets]
    if not deduped:
        return ""

    run_dir = os.path.expanduser(f"~/mega_runs/{run_id}")
    os.makedirs(run_dir, exist_ok=True)
    targets_file = os.path.join(run_dir, "httpx_targets.txt")
    with open(targets_file, "w", encoding="utf-8") as f:
        for t in deduped:
            f.write(t + "\n")
    return targets_file.replace("\\", "/")


def _is_internal_host(hostname: str) -> bool:
    import ipaddress
    h = (hostname or "").strip().lower()
    if not h:
        return False
    if h in ("localhost", "testbed") or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def _select_priority_web_targets(
    scope: dict,
    httpx_data: dict,
    post_httpx_decision: dict | None,
    max_targets: int = 5,
) -> list:
    """
    يدمج اختيارات decide_after_httpx مع الروابط الحية الفعلية من httpx_summary.json
    لتوجيه Katana و dirsearch (بما فيها الـ Virtual Hosts المحلية مثل *.megalab.local).
    """
    from urllib.parse import urlparse

    live_entries = (httpx_data or {}).get("live_urls", []) or []
    live_map = {}
    live_by_host = {}
    for entry in live_entries:
        u = str((entry or {}).get("url") or "").strip()
        if not u:
            continue
        live_map[u.rstrip("/")] = u
        hn = (urlparse(u).hostname or "").lower()
        if hn and hn not in live_by_host:
            live_by_host[hn] = u

    active_url = (scope.get("active_url") or "").strip()
    active_host = (urlparse(active_url).hostname or "").lower() if active_url else ""
    active_is_internal = _is_internal_host(active_host)

    selected = []
    if active_url:
        selected.append(active_url)

    # 1) الروابط التي اختارها LLM في post_httpx (بشرط وجودها فعلياً في نتايج httpx)
    for raw_prio in (post_httpx_decision or {}).get("priority_live_urls", []) or []:
        cand = str(raw_prio).strip()
        if not cand:
            continue
        matched = live_map.get(cand.rstrip("/"))
        if not matched:
            cand_host = (urlparse(cand if "://" in cand else f"http://{cand}").hostname or "").lower()
            matched = live_by_host.get(cand_host)
        if matched:
            m_host = (urlparse(matched).hostname or "").lower()
            # لو شغالين على لاب داخلي، نفضل الأهداف الداخلية/المحلية على الدومين الباسيف الخارجي
            if active_is_internal and not _is_internal_host(m_host):
                continue
            selected.append(matched)

    # 2) ضم كل الـ .local live virtual hosts التي أثبت httpx أنها شغالة
    for u in live_map.values():
        hn = (urlparse(u).hostname or "").lower()
        if hn.endswith(".local") or (not active_is_internal and hn):
            selected.append(u)

    deduped = list(dict.fromkeys(selected))
    return deduped[:max_targets]


def main(
    passive_source: str = "mock_passive_output.json",
    manual_override: dict = None,
    skip_web_recon: bool = False,
    httpx_limit: int = 50,
    skip_triage: bool = False,
):
    # 1. إعداد الـ Run ID الموحد وتهيئة الـ LLM في VRAM قبل الترياج
    temp_run_id = f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    if manual_override and "run_id" in manual_override:
        temp_run_id = manual_override["run_id"]
    set_run_id(temp_run_id)
    set_priority_web_targets([])
    preflight_llm()

    from decisions import (
        decide_post_triage,
        decide_after_subfinder,
        decide_after_httpx,
        decide_after_nmap,
        decide_after_katana,
        decide_after_dirsearch,
        decide_after_secretfinder,
        decide_after_recon,
    )
    decisions = {}

    # 2. Level 1: Intel & Triage Layer + post_triage steering
    intel_brief = None
    passive_clean = (passive_source or "").strip()
    passive_resolved = ""
    if passive_clean and passive_clean.lower() not in ("none", "skip"):
        if os.path.exists(passive_clean):
            passive_resolved = passive_clean
        else:
            fallback_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), passive_clean)
            if os.path.exists(fallback_path):
                passive_resolved = fallback_path

    if skip_triage or passive_clean.lower() in ("", "none", "skip"):
        print("\n[⏭️ LEVEL 1] Passive Triage skipped (--skip-triage).")
        logging.info("SKIP Level 1 Passive Triage (skip_triage=%s, passive=%s)", skip_triage, passive_clean)
        decisions["post_triage"] = {"skipped": True, "reason": "skipped by user (--skip-triage)"}
    elif not passive_resolved:
        msg = f"Passive scan file not found: {passive_clean}"
        print(f"\n[⚠️ LEVEL 1] {msg} — skipping Level 1 Triage.")
        logging.warning(msg)
        decisions["post_triage"] = {"skipped": True, "reason": msg}
    else:
        print(f"\n[🛡️ LEVEL 1] Processing Passive Scan from: {passive_resolved}...")
        try:
            from Agent_triage import run_triage_analysis
            intel_brief = run_triage_analysis(passive_resolved, run_id=temp_run_id)
            ti = intel_brief["target_info"]
            if ti.get("status") == "blocked_ssrf":
                print(f"[⚠️ LEVEL 1] Passive scan was blocked (SSRF guard): {ti.get('url')}")
            elif ti.get("grade_reliable") is False or ti.get("page_is_representative") is False:
                print(f"[⚠️ LEVEL 1] Passive grade flagged UNRELIABLE ({ti.get('coverage_note') or 'incomplete coverage'}).")
            print("[✅ LEVEL 1] Intel Brief ready!")
            print(f"            Discovered domains: {intel_brief['discovered_domains']['all_target_domains']}")
            print(f"            Exposed Secrets   : {len(intel_brief['exposed_secrets'])}")
            print(f"            Target Grade      : {ti['grade']} (Score: {ti['score']})")
        except Exception as e:
            logging.error("Failed to run Level 1 Triage: %s", e)
            print(f"[⚠️ LEVEL 1] Triage failed: {e}")
            decisions["post_triage"] = {"error": str(e)}

    # 3. بناء الـ Scope بمرونة
    scope = build_scope(manual_override=manual_override, intel_brief=intel_brief)
    scope["run_id"] = temp_run_id
    set_run_id(scope["run_id"])
    set_active_host(scope.get("active_host", ""))

    log_path = setup_logging(scope["run_id"])
    logging.info("SCOPE %s", json.dumps(scope))
    print(f"\nrun_id = {scope['run_id']}")
    print(f"log    = {log_path}")

    if intel_brief:
        decisions["post_triage"] = decide_post_triage(scope["run_id"], intel_brief=intel_brief)
        print(f"[🧠 DECISION post_triage] focus={decisions['post_triage'].get('immediate_focus', '')}")

    stages = []

    # fail-fast: تقليل التكرار لحماية الـ VRAM والوقت
    all_agents = (
        nmap_agent, whatweb_agent, subdomain_agent,
        httpx_agent, katana_agent, dirsearch_agent, secretfinder_agent,
    )
    for ag in all_agents:
        ag.max_retry_limit = 1
        ag.max_iter = 2

    # =========================================================
    # المرحلة 1: جمع الأصول + قرارات فورية بعد كل مرحلة
    # =========================================================
    subfinder_priority_targets = []
    if scope.get("passive_domain"):
        stages.append(run_specialist(
            subdomain_agent, "Subfinder",
            "Enumerate subdomains for {target}. Call the Subfinder Subdomain Tool ONCE. "
            "Report total_count, sensitive_count, sensitive_findings, top_prefixes, "
            "full_data_path, run_id, next_step. NEVER invent subdomains.",
            "Structured summary from the tool output only.",
            scope["passive_domain"]))
        decisions["post_subfinder"] = decide_after_subfinder(scope["run_id"])
        subfinder_priority_targets = decisions["post_subfinder"].get("priority_targets", []) or []
        print(f"[🧠 DECISION post_subfinder] priority_targets={subfinder_priority_targets[:5]}")
    else:
        stages.append({"stage": "Subfinder", "status": "skipped"})
        logging.info("SKIP Subfinder (no passive domain)")

    if scope.get("active_host"):
        stages.append(run_specialist(
            nmap_agent, "Nmap",
            "Scan the target {target} using your tool EXACTLY ONCE, then report the exact "
            "open ports and services from the JSON. Do not guess.",
            "Clean summary of real open ports/services returned by the tool.",
            scope["active_host"]))
        decisions["post_nmap"] = decide_after_nmap(scope["run_id"])
        print(f"[🧠 DECISION post_nmap] top_target={decisions['post_nmap'].get('top_target', '')}")
    else:
        stages.append({"stage": "Nmap", "status": "skipped"})
        logging.info("SKIP Nmap (no active_host)")

    if scope.get("active_url"):
        stages.append(run_specialist(
            whatweb_agent, "WhatWeb",
            "Scan the target {target} using your tool EXACTLY ONCE, then report the exact "
            "web technologies from the JSON. Do not guess.",
            "Clean summary of real web technologies returned by the tool.",
            scope["active_url"]))
    else:
        stages.append({"stage": "WhatWeb", "status": "skipped"})
        logging.info("SKIP WhatWeb (no active_url)")

    # =========================================================
    # المرحلة 2: تصفية النطاقات الحية (httpx) + قرار post_httpx يوجه المرحلة 3
    # =========================================================
    httpx_file = _prepare_httpx_targets(
        scope["run_id"], scope, max_targets=httpx_limit, priority_targets=subfinder_priority_targets
    )
    if httpx_file:
        stages.append(run_specialist(
            httpx_agent, "httpx",
            f"Probe live targets from file_path='{httpx_file}' using the httpx Liveness Tool ONCE "
            f"with max_targets={httpx_limit}. Do NOT list domains manually; pass file_path directly.",
            "JSON summary of live URLs.",
        ))
    else:
        stages.append({"stage": "httpx", "status": "skipped"})
        logging.info("SKIP httpx (no targets to probe)")

    # تشغيل decide_after_httpx فوراً قبل Katana/dirsearch لاختيار الروابط الحية ذات الأولوية
    decisions["post_httpx"] = decide_after_httpx(scope["run_id"])
    httpx_art = fetch_artifact(scope["run_id"], "httpx_summary.json")
    httpx_data = (httpx_art.get("data") or {}) if httpx_art.get("status") == "success" else {}

    web_target = scope.get("active_url", "").strip()
    priority_web_targets = _select_priority_web_targets(scope, httpx_data, decisions["post_httpx"], max_targets=5)
    if not web_target and priority_web_targets:
        web_target = priority_web_targets[0]
        scope["active_url"] = web_target
        logging.info("Selected web_target from decide_after_httpx: %s", web_target)

    if priority_web_targets:
        set_priority_web_targets(priority_web_targets)
        scope["priority_web_targets"] = priority_web_targets
        print(f"[🧠 DECISION post_httpx] priority_web_targets={priority_web_targets}")
        logging.info("Steered web recon targets from post_httpx: %s", priority_web_targets)

    # =========================================================
    # المرحلة 3: خريطة الويب السطحية مع توجيه فوري بين الأدوات
    # =========================================================
    if web_target and not skip_web_recon:
        stages.append(run_specialist(
            katana_agent, "Katana",
            "Crawl {target} using the Katana Crawler Tool EXACTLY ONCE to extract URLs, "
            "query parameters, forms, and JS files. Report only what the tool returns.",
            "Summary of discovered URLs, parameters, and forms.",
            web_target))
        decisions["post_katana"] = decide_after_katana(scope["run_id"])
        print(f"[🧠 DECISION post_katana] rationale={str(decisions['post_katana'].get('priority_rationale', ''))[:140]}")

        stages.append(run_specialist(
            dirsearch_agent, "dirsearch",
            "Scan {target} using the DirSearch Tool EXACTLY ONCE to discover hidden paths "
            "and sensitive files (.git, .env, /admin, /backup). Report only real paths found.",
            "Summary of interesting and sensitive hidden paths.",
            web_target))
        decisions["post_dirsearch"] = decide_after_dirsearch(scope["run_id"])
        print(f"[🧠 DECISION post_dirsearch] critical_paths={len(decisions['post_dirsearch'].get('critical_paths', []))}")

        stages.append(run_specialist(
            secretfinder_agent, "SecretFinder",
            "Scan {target} using the SecretFinder Tool EXACTLY ONCE to detect exposed API keys, "
            "JWTs, and credentials in JavaScript files. Report only real findings.",
            "Summary of discovered JS secrets and their types.",
            web_target))
        decisions["post_secretfinder"] = decide_after_secretfinder(scope["run_id"])
        print(f"[🧠 DECISION post_secretfinder] auth_impact={str(decisions['post_secretfinder'].get('auth_impact', ''))[:140]}")
    else:
        reason = "skip_web_recon=True" if skip_web_recon else "no web_target"
        for st_name in ("Katana", "dirsearch", "SecretFinder"):
            stages.append({"stage": st_name, "status": "skipped"})
        logging.info("SKIP Web Surface Recon (%s)", reason)

    decisions["post_recon"] = decide_after_recon(scope["run_id"])

    # 4) الدمج الحتمي (Deterministic Merge) → unified_recon.json
    report = build_unified_recon(scope["run_id"], scope, stages, intel_brief=intel_brief)
    report["llm_decisions"] = decisions
    unified_path = save_unified(report)
    logging.info("UNIFIED %s overall=%s", unified_path, report["validation"]["overall"])

    manifest = {
        "scope": scope,
        "stages": stages,
        "llm_decisions": decisions,
        "artifact_status": report["artifact_status"],
        "counts": report["counts"],
        "validation": report["validation"],
        "unified_path": unified_path,
    }
    run_dir = os.path.expanduser(f"~/mega_runs/{scope['run_id']}")
    with open(os.path.join(run_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    print("\n=== UNIFIED RECON ===")
    print("counts    :", report["counts"])
    print("artifacts :", report["artifact_status"])
    print("overall   :", report["validation"]["overall"])
    for w in report["validation"]["warnings"]:
        print("  ⚠️", w)
    for e in report["validation"]["errors"]:
        print("  ❌", e)
    if report["exposure_notes"]:
        print("exposure  :", report["exposure_notes"])

    wat = report["attack_surface"].get("web_attack_targets", {})
    print("\n=== WEB ATTACK SURFACE READY FOR WEB MANAGER ===")
    print(
        f"  IDOR={len(wat.get('idor', []))} | SQLi={len(wat.get('sqli', []))} | "
        f"XSS={len(wat.get('xss', {}).get('candidates', []))} (CSP unsafe-inline={wat.get('xss', {}).get('csp_allows_unsafe_inline')}) | "
        f"SSRF={len(wat.get('ssrf', []))} | LFI={len(wat.get('path_traversal_lfi', []))} | "
        f"CmdI/SSTI={len(wat.get('cmd_injection_ssti', []))} | Upload={len(wat.get('file_upload', []))} | "
        f"Hidden/PrivEsc={len(wat.get('sensitive_exposure_privesc', []))} | "
        f"PII/Sensitive={len(wat.get('pii_and_sensitive_endpoints', []))} | Tokens={len(wat.get('auth_jwt_tokens', []))}"
    )
    print("unified   :", unified_path)

    print("\n=== LLM DECISIONS ===")
    for name, d in decisions.items():
        print(f"  [{name}] {json.dumps(d, ensure_ascii=False)[:250]}")

    if report["validation"]["errors"]:
        logging.warning("⚠️ Unified recon finished with validation errors: %s", report["validation"]["errors"])
        print(f"\n⚠️ RECON COMPLETED WITH ERRORS: {report['validation']['errors']}")
        raise SystemExit(1)
    else:
        print("\n✅ FULL RECON PIPELINE VERIFIED: unified_recon.json + web_attack_targets + graph_seed ready!")
    if scope.get("active_host") and report["counts"]["services"] == 0:
        logging.warning("⚠️ Nmap returned 0 open ports for host %s", scope["active_host"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Deterministic Recon Orchestrator (Windows)")
    parser.add_argument("--lab", action="store_true", help="Run against local VEXORA Vulnerable Lab (127.0.0.1:8888 + lab_passive_output.json)")
    parser.add_argument("--domain", default=None, help="Target domain for Subfinder (default: civo.com)")
    parser.add_argument("--host", default=None, help="Active host for Nmap (default: 172.17.0.2, or 127.0.0.1 with --lab)")
    parser.add_argument("--url", default=None, help="Active URL for Web Recon (default: http://172.17.0.2, or http://127.0.0.1:8888 with --lab)")
    parser.add_argument("--passive", default=None, help="Path to passive scan JSON")
    parser.add_argument("--httpx-limit", type=int, default=50, help="Max targets for httpx probe (default: 50)")
    parser.add_argument("--skip-triage", action="store_true", help="Skip Level 1 Passive Triage & post_triage LLM")
    parser.add_argument("--skip-web-recon", action="store_true", help="Skip Katana, dirsearch, and SecretFinder")
    args = parser.parse_args()

    domain = args.domain.strip() if args.domain is not None else ("" if args.lab else "civo.com")
    host = args.host.strip() if args.host is not None else ("127.0.0.1" if args.lab else "172.17.0.2")
    url = args.url.strip() if args.url is not None else ("http://127.0.0.1:8888" if args.lab else "http://172.17.0.2")
    passive = args.passive.strip() if args.passive is not None else ("lab_passive_output.json" if args.lab else "mock_passive_output.json")

    manual_override = {
        "passive_domain": domain,
        "active_host": host,
        "active_url": url,
    }
    main(
        passive_source=passive,
        manual_override=manual_override,
        skip_web_recon=args.skip_web_recon,
        httpx_limit=args.httpx_limit,
        skip_triage=args.skip_triage,
    )
