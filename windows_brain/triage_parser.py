"""
triage_parser.py
================
Deterministic extraction and parsing for Passive Security Scanner output.
- No LLM hallucination: 100% deterministic parsing in Python.
- Extracts high-value intelligence: targets, SAN domains, exposed secrets, defense weaknesses.
- Produces a structured Intel Brief Seed for Level 1 Triage Agent & Level 2 Recon Manager.
"""
import json
import os
import re
from urllib.parse import urlparse


def _clean_domain(domain: str) -> str:
    """Removes wildcard prefix, ports, and schemes from a domain string."""
    d = domain.strip().lower()
    if "://" in d:
        d = urlparse(d).hostname or d
    d = d.split(":")[0].split("/")[0]
    if d.startswith("*."):
        d = d[2:]
    return d


def parse_passive_scan(source) -> dict:
    """
    Parses passive security scan results from a dict or file path.
    Returns a structured dictionary with all actionable intelligence.
    """
    if isinstance(source, str):
        if os.path.exists(source):
            with open(source, "r", encoding="utf-8") as f:
                data = json.load(f)
        else:
            data = json.loads(source)
    elif isinstance(source, dict):
        data = source
    else:
        raise ValueError("source must be a file path, JSON string, or dict")

    # 1. Target Information + Coverage/Reliability Metadata
    raw_url = data.get("url", "")
    parsed_url = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
    primary_domain = parsed_url.hostname or _clean_domain(raw_url) or ""

    target_info = {
        "scan_id": data.get("scanId", ""),
        "url": raw_url,
        "primary_domain": primary_domain,
        "status": data.get("status", "complete"),
        "tests_run": data.get("tests_run"),
        "page_is_representative": data.get("page_is_representative"),
        "grade_reliable": data.get("grade_reliable"),
        "coverage_note": data.get("coverage_note"),
        "waf": data.get("waf"),
        "score": data.get("score"),
        "grade": data.get("grade", "N/A"),
        "duration_seconds": data.get("duration_seconds", 0),
        "total_findings": data.get("total_findings", len(data.get("findings", []))),
        "summary_counts": data.get("summary", {}),
    }

    # 2. Extract SAN Domains (Asset Expansion from SSL/TLS)
    tests = data.get("tests", {})
    ssl_test = tests.get("test_04_ssl_tls", {})
    ssl_details = ssl_test.get("details", {})
    cert_info = ssl_details.get("certificate", {})
    raw_sans = cert_info.get("san_dns", [])

    clean_sans = sorted(list({_clean_domain(s) for s in raw_sans if s}))
    discovered_domains = {
        "primary": primary_domain,
        "san_raw": raw_sans,
        "san_clean": clean_sans,
        "all_target_domains": sorted(list({d for d in ([primary_domain] + clean_sans) if d})),
    }

    # 3. Extract High-Risk Secrets (Credentials, API Keys)
    exposed_secrets = []
    secrets_test = tests.get("test_01_secrets", {})
    for finding in secrets_test.get("findings", []):
        exposed_secrets.append({
            "id": finding.get("id", ""),
            "title": finding.get("title", ""),
            "severity": finding.get("severity", "high"),
            "location": finding.get("location", ""),
            "evidence": finding.get("evidence", ""),
            "poc": finding.get("poc", ""),
            "remediation": finding.get("remediation", ""),
            "detection_method": finding.get("detection_method", ""),
        })

    # Fallback: scan global findings list for test_01_secrets findings (strict match to avoid FPs)
    if not exposed_secrets:
        for f in data.get("findings", []):
            if not isinstance(f, dict):
                continue
            if f.get("module") == "test_01_secrets" or (not f.get("module") and f.get("cwe") == "CWE-798"):
                exposed_secrets.append({
                    "id": f.get("id", ""),
                    "title": f.get("title", ""),
                    "severity": f.get("severity", "high"),
                    "location": f.get("location", ""),
                    "evidence": f.get("evidence", ""),
                    "poc": f.get("poc", ""),
                    "remediation": f.get("remediation", ""),
                    "detection_method": f.get("detection_method", ""),
                })

    # 4. Extract Defense Profile (CSP, Headers, SSL, Cookies, Email)
    headers_test = tests.get("test_05_security_headers", {})
    headers_ran = headers_test.get("status") == "complete" or bool(headers_test.get("findings"))
    header_findings = headers_test.get("findings", [])

    # Check CSP unsafe-inline / unsafe-eval / frame-ancestors, Server, X-Powered-By, HSTS
    csp_unsafe_inline = False
    csp_unsafe_eval = False
    csp_missing_frame_ancestors = False
    server_header = ""
    x_powered_by = ""
    hsts_issues = []
    hsts_missing = False

    for hf in header_findings:
        title_low = hf.get("title", "").lower()
        evidence = hf.get("evidence", "") or ""
        ev_low = evidence.lower()
        if "unsafe-inline" in title_low:
            csp_unsafe_inline = True
        if "unsafe-eval" in title_low:
            csp_unsafe_eval = True
        if "frame-ancestors" in title_low:
            csp_missing_frame_ancestors = True
        if "server header" in title_low:
            if ":" in evidence:
                server_header = evidence.split(":", 1)[1].strip()
            else:
                server_header = evidence
        if "x-powered-by" in title_low:
            if ":" in evidence:
                x_powered_by = evidence.split(":", 1)[1].strip()
            else:
                x_powered_by = evidence
        if "hsts" in title_low:
            hsts_issues.append(evidence)
            if "missing" in title_low or "not found" in ev_low or "not set" in ev_low:
                hsts_missing = True

    # Frontend SCA / Vulnerable Libraries (test_02_frontend_libs)
    libs_test = tests.get("test_02_frontend_libs", {})
    vulnerable_libraries = [
        {
            "title": lf.get("title", ""),
            "severity": lf.get("severity", "medium"),
            "location": lf.get("location", ""),
            "cwe": lf.get("cwe", ""),
        }
        for lf in libs_test.get("findings", [])
    ]

    # Cookies & CORS summaries (test_03_cookies, test_08_cors)
    cookies_findings = tests.get("test_03_cookies", {}).get("findings", [])
    weak_cookies = [
        {
            "title": cf.get("title", ""),
            "severity": cf.get("severity", "low"),
            "location": cf.get("location", ""),
        }
        for cf in cookies_findings
        if "no cookies" not in cf.get("title", "").lower()
    ]
    cors_issues = [
        {
            "title": cr.get("title", ""),
            "severity": cr.get("severity", "low"),
            "location": cr.get("location", ""),
        }
        for cr in tests.get("test_08_cors", {}).get("findings", [])
    ]

    # Email security
    email_test = tests.get("test_07_email_security", {})
    dmarc_policy = "unknown"
    for ef in email_test.get("findings", []):
        if "dmarc" in ef.get("title", "").lower():
            ev = ef.get("evidence", "")
            m = re.search(r"p=([a-z]+)", ev, re.I)
            if m:
                dmarc_policy = m.group(1).lower()

    # SRI Issues count
    sri_test = tests.get("test_09_sri", {})
    sri_count = len(sri_test.get("findings", []))

    defense_profile = {
        "server_header": server_header,
        "x_powered_by": x_powered_by,
        "csp": {
            "allows_unsafe_inline": csp_unsafe_inline,
            "allows_unsafe_eval": csp_unsafe_eval,
            "missing_frame_ancestors": csp_missing_frame_ancestors,
            "xss_defense_weakened": csp_unsafe_inline or csp_unsafe_eval,
        },
        "hsts": {
            "configured": (not hsts_missing) if headers_ran else None,
            "notes": hsts_issues,
        },
        "email_security": {
            "dmarc_policy": dmarc_policy,
            "spoofing_vulnerable": dmarc_policy in ["none", "unknown"],
        },
        "ssl_tls": {
            "protocols": ssl_details.get("protocols", []),
            "ocsp_stapling": ssl_details.get("ocsp_stapling", False),
            "ja3s": ssl_details.get("ja3s", ""),
            "alpn": ssl_details.get("alpn", []),
            "issuer": cert_info.get("issuer", ""),
            "days_until_expiry": cert_info.get("days_until_expiry", None),
        },
        "sri_missing_count": sri_count,
        "no_cookies_observed": any("no cookies" in f.get("title", "").lower() for f in cookies_findings),
        "weak_cookies": weak_cookies,
        "cors_issues": cors_issues,
        "vulnerable_libraries": vulnerable_libraries,
    }

    # 5. Extract all High / Critical findings
    high_critical_findings = []
    for f in data.get("findings", []):
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "")).lower()
        if sev in ["critical", "high"]:
            high_critical_findings.append({
                "id": f.get("id", ""),
                "module": f.get("module", ""),
                "title": f.get("title", ""),
                "severity": sev,
                "location": f.get("location", ""),
                "cwe": f.get("cwe", ""),
                "owasp": f.get("owasp", ""),
                "evidence_snippet": (f.get("evidence", "") or "")[:250],
            })

    # 6. Build the Intel Brief Seed
    intel_brief_seed = {
        "target": target_info,
        "discovered_domains": discovered_domains,
        "exposed_secrets": exposed_secrets,
        "defense_profile": defense_profile,
        "high_critical_findings": high_critical_findings,
        "counts": {
            "total_findings": target_info["total_findings"],
            "high_critical_count": len(high_critical_findings),
            "secrets_count": len(exposed_secrets),
            "san_domains_count": len(clean_sans),
            "vulnerable_libraries_count": len(vulnerable_libraries),
            "weak_cookies_count": len(weak_cookies),
            "cors_issues_count": len(cors_issues),
        }
    }

    return intel_brief_seed


if __name__ == "__main__":
    import pprint
    sample_path = os.path.join(os.path.dirname(__file__), "mock_passive_output.json")
    if os.path.exists(sample_path):
        parsed = parse_passive_scan(sample_path)
        print("=== TEST PARSER SUCCESS ===")
        print(f"Target: {parsed['target']['url']} (Grade: {parsed['target']['grade']}, Score: {parsed['target']['score']})")
        print(f"Discovered Domains: {parsed['discovered_domains']['all_target_domains']}")
        print(f"Exposed Secrets: {len(parsed['exposed_secrets'])}")
        print(f"High/Critical Findings: {len(parsed['high_critical_findings'])}")
        print(f"CSP allows unsafe-inline: {parsed['defense_profile']['csp']['allows_unsafe_inline']}")
        print(f"Server header: {parsed['defense_profile']['server_header']}")
