"""
recon_merge.py — الدمج الحتمي (Deterministic Merge)
بيقرا كل الـ artifacts من Kali (Nmap, WhatWeb, Subfinder, httpx, Katana, dirsearch, SecretFinder)
مع مخرجات Level 1 Triage ويطلع unified_recon.json + web_attack_targets + graph_seed لـ Neo4j.
الكود بيعمل الدمج، مش الـ LLM (مفيش نسيان ولا هلوسة).
"""
import hashlib
import json
import logging
import os
import re
from urllib.parse import urlparse, parse_qs
from mcp_client import call_kali_mcp_tool

INFRA_SERVICES = {"ftp", "ssh", "telnet", "smtp", "pop3", "imap", "mysql", "mariadb", "dns"}
WEB_SERVICES = {"http", "https", "http-alt", "http-proxy", "ssl/http"}

_IDOR_PARAMS = {
    "id", "user_id", "userid", "uid", "account_id", "accountid",
    "profile_id", "order_id", "item_id", "doc_id", "post_id", "member_id",
}
_SQLI_PARAMS = {
    "id", "search", "q", "query", "keyword", "filter", "sort", "order",
    "cat", "category", "user", "username", "email", "login", "name", "item", "product",
}
_XSS_PARAMS = {
    "q", "search", "query", "name", "msg", "message", "comment", "title",
    "input", "text", "redirect", "next", "callback", "error", "lang",
}
_SSRF_PARAMS = {
    "url", "uri", "link", "src", "dest", "redirect", "next", "return",
    "callback", "webhook", "fetch", "image", "img", "feed", "host", "proxy",
}
_LFI_PARAMS = {
    "file", "path", "page", "template", "doc", "include", "dir",
    "load", "view", "download", "read", "folder",
}
_CMDI_SSTI_PARAMS = {
    "cmd", "exec", "command", "run", "ping", "host", "ip",
    "template", "tpl", "render", "eval", "code", "shell",
}
_UPLOAD_KW_RE = re.compile(
    r"(?<![a-z0-9])(?:upload|uploads|avatar|attachment|file_import|import_file)(?![a-z0-9])",
    re.I,
)
_BIZ_LOGIC_PARAMS = {"qty", "quantity", "price", "amount", "discount", "coupon", "step", "total", "balance"}

_SENSITIVE_EXT_RE = re.compile(
    r"\.(?:xlsx|xls|csv|pdf|docx|doc|sql|sqlite|db|db3|bak|backp|bkp|old|temp|tmp|"
    r"zip|tar|tar\.gz|tar\.bz2|gz|7z|rar|env|log|json|xml|yml|yaml|config|conf|ini|cfg|"
    r"key|pem|ppk|ovpn|rdp|p12|pfx|crt|cer|jks|keystore|properties|aws|secret|token|oauth|swp)$",
    re.I,
)
_SENSITIVE_KW_RE = re.compile(
    r"(?<![a-z0-9])(?:\.git|\.env|backup|dump|export|database|db_backup|db_dump|"
    r"confidential|internal|private|secret|admin|administrator|users|employee|employees|"
    r"payroll|hr|finance|financial|credential|credentials|password|passwd|pwd|token|"
    r"api_key|apikey|access_key|secret_key|aws_key|s3_key|identity|ssn|social_security|"
    r"dob|date_of_birth|address|phone|mobile|email|salary|bank|account|cvv|expiry|"
    r"phpinfo|swagger|config)(?![a-z0-9])",
    re.I,
)
_PII_API_PATH_RE = re.compile(
    r"(?:/api/v\d+/(?:users|customers|employees|accounts|orders|invoices)|"
    r"/api/(?:user|users|customer|customers|employee|employees|admin)|"
    r"/export/|/backup/|/dump/|/download/|/files/|/uploads/|/documents/|"
    r"/reports/|/statements/|/invoices/|/receipts/|/payroll/)",
    re.I,
)
_PII_IDOR_HINT_RE = re.compile(
    r"(?:/api/v?\d*/?(?:user|users|customer|customers|employee|employees|account|accounts|order|orders|invoice|invoices|report|reports|statement|statements|receipt|receipts)|/export/|/download/)",
    re.I,
)


def _match_pii_sensitive(url_or_path: str) -> list:
    """يفحص امتدادات وكلمات ومسارات PII/حساسة ويرجع أسباب التطابق."""
    parsed = urlparse(url_or_path or "")
    path_only = parsed.path or url_or_path or ""
    reasons = []
    if _SENSITIVE_EXT_RE.search(path_only):
        reasons.append("sensitive_extension")
    if _PII_API_PATH_RE.search(url_or_path or ""):
        reasons.append("pii_api_path")
    if _SENSITIVE_KW_RE.search(url_or_path or ""):
        reasons.append("sensitive_keyword")
    return reasons


def _short_id(val: str) -> str:
    return hashlib.sha1(val.encode("utf-8", errors="ignore")).hexdigest()[:10]


def fetch_artifact(run_id: str, filename: str) -> dict:
    """بيقرا artifact من Kali عبر get_artifact (code-side)."""
    path = f"~/mega_runs/{run_id}/{filename}"
    try:
        res = json.loads(call_kali_mcp_tool("get_artifact", {"path": path}))
        if res.get("status") != "success":
            return {"ok": False, "status": res.get("status", "failed"),
                    "error": res.get("error"), "data": {}}
        return {"ok": True, "status": "success", "data": res.get("data", {})}
    except Exception as e:
        return {"ok": False, "status": "failed", "error": str(e), "data": {}}


def _fetch_tool_result(run_id: str, summary_filename: str, full_filename: str = "", enabled: bool = True) -> dict:
    """بيقرا ملف الملخص وبيتحقق من الـ inner status بتاع الأداة، ويجيب القائمة الكاملة لو نجحت."""
    if not enabled:
        return {"ok": False, "status": "skipped", "data": {}, "full_data": []}
    summary = fetch_artifact(run_id, summary_filename)
    if not summary["ok"]:
        return {"ok": False, "status": summary.get("status", "not_found"),
                "error": summary.get("error"), "data": {}, "full_data": []}
    data = summary.get("data") or {}
    inner_status = data.get("status", "success") if isinstance(data, dict) else "success"
    if inner_status != "success":
        return {"ok": False, "status": inner_status,
                "error": data.get("error") if isinstance(data, dict) else None,
                "data": data, "full_data": []}
    full_data = []
    if full_filename:
        full_art = fetch_artifact(run_id, full_filename)
        if full_art["ok"]:
            raw = full_art.get("data")
            if isinstance(raw, list):
                full_data = raw
            elif isinstance(raw, dict) and isinstance(raw.get("results"), list):
                full_data = raw["results"]
    return {"ok": True, "status": "success", "data": data, "full_data": full_data}


def _service_entry(host: str, p: dict) -> dict:
    product = p.get("product") or p.get("service", "unknown")
    version = p.get("version_normalized") or ""
    known = bool(p.get("version_known"))
    rng = p.get("version_range")
    svc = p.get("service", "unknown")

    if known:
        key = f"{product}:{version}"
    elif rng:
        key = f"{product}:{rng['min']}-{rng['max']}"
    else:
        key = product

    return {
        "id": f"service:{host}:{p.get('port')}/{p.get('protocol', 'tcp')}",
        "host": host,
        "port": p.get("port"),
        "protocol": p.get("protocol", "tcp"),
        "service": svc,
        "product": product,
        "version": version,
        "version_known": known,
        "version_range": rng,
        "raw_version": p.get("version"),
        "cve_lookup_key": key,
        "match_confidence": p.get("match_confidence") or ("version_exact" if known else "product_only"),
        "ownership_hint": ("infra_or_provider" if svc in INFRA_SERVICES
                        else "app_or_web" if svc in WEB_SERVICES else "unknown"),
    }


def _infer_param_attacks(param_name: str) -> list:
    low = param_name.lower()
    attacks = []
    if low in _IDOR_PARAMS or low.endswith("_id"):
        attacks.append("IDOR")
    if low in _SQLI_PARAMS:
        attacks.append("SQLi")
    if low in _XSS_PARAMS:
        attacks.append("XSS")
    if low in _SSRF_PARAMS:
        attacks.append("SSRF")
    if low in _LFI_PARAMS:
        attacks.append("LFI")
    if low in _CMDI_SSTI_PARAMS:
        attacks.append("CmdI/SSTI")
    if low in _BIZ_LOGIC_PARAMS:
        attacks.append("BusinessLogic")
    return attacks or ["GenericInjection"]


def _is_host_in_scope(url_str: str, allowed_hosts: set[str] | None, passive_domain: str = "") -> bool:
    """Returns True if url_str belongs to allowed_hosts (or is a subdomain of passive_domain)."""
    if not allowed_hosts and not passive_domain:
        return True
    parsed = urlparse(url_str or "")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return True  # Relative path belongs to target origin
    if allowed_hosts and host in allowed_hosts:
        return True
    pd = (passive_domain or "").strip().lower().rstrip(".")
    if pd and (host == pd or host.endswith("." + pd)):
        return True
    return False


def classify_web_attack_targets(
    crawled_urls: list,
    hidden_paths: list,
    js_secrets: list,
    live_urls: list,
    intel_brief: dict = None,
    allowed_hosts: set[str] | None = None,
    passive_domain: str = "",
) -> dict:
    """
    تصنيف حتمي لنقاط الهجوم عشان Web Attack Manager يدخل بعيون مفتوحة بدل ما يخمن.
    Filters out-of-origin URLs when allowed_hosts or passive_domain is supplied.
    """
    idor, sqli, xss, ssrf, lfi, cmdi, upload, biz_logic = [], [], [], [], [], [], [], []
    norm_allowed = {str(h).strip().lower().rstrip(".") for h in (allowed_hosts or set()) if h and str(h).strip()}

    for item in crawled_urls or []:
        raw_u = item.get("url", "")
        method = item.get("method", "GET")
        if not raw_u or not _is_host_in_scope(raw_u, norm_allowed, passive_domain):
            continue
        parsed = urlparse(raw_u)
        q_params = list(parse_qs(parsed.query, keep_blank_values=True).keys())
        form_fields = [f for f in (item.get("fields") or []) if isinstance(f, str)]
        all_params = list(dict.fromkeys(q_params + form_fields))
        low_params = {p.lower(): p for p in all_params}

        # 1. IDOR (numeric path segments OR ID params)
        if re.search(r"/\d+(?:/|$)", parsed.path) or any(
            lp in _IDOR_PARAMS or lp.endswith("_id") for lp in low_params
        ):
            idor.append({"url": raw_u, "method": method, "params": all_params})

        # 2. SQLi
        if any(lp in _SQLI_PARAMS for lp in low_params) or (method == "POST" and all_params):
            sqli.append({"url": raw_u, "method": method, "params": all_params})

        # 3. XSS
        if any(lp in _XSS_PARAMS for lp in low_params) or (method == "POST" and all_params):
            xss.append({"url": raw_u, "method": method, "params": all_params})

        # 4. SSRF
        if any(lp in _SSRF_PARAMS for lp in low_params):
            ssrf.append({"url": raw_u, "method": method, "params": [p for p in all_params if p.lower() in _SSRF_PARAMS]})

        # 5. LFI / Path Traversal
        if any(lp in _LFI_PARAMS for lp in low_params):
            lfi.append({"url": raw_u, "method": method, "params": [p for p in all_params if p.lower() in _LFI_PARAMS]})

        # 6. Command Injection / SSTI
        if any(lp in _CMDI_SSTI_PARAMS for lp in low_params):
            cmdi.append({"url": raw_u, "method": method, "params": [p for p in all_params if p.lower() in _CMDI_SSTI_PARAMS]})

        # 7. File Upload (word-boundary match so e.g. 'important' is not flagged)
        if _UPLOAD_KW_RE.search(parsed.path):
            upload.append({"url": raw_u, "method": method, "params": all_params})

        # 8. Business Logic (cart, checkout, order, qty/price/coupon/step)
        if (
            any(kw in parsed.path.lower() for kw in ("/cart", "/checkout", "/shop/", "/order", "/payment", "/transfer"))
            or any(lp in _BIZ_LOGIC_PARAMS for lp in low_params)
        ):
            biz_logic.append({"url": raw_u, "method": method, "params": all_params})

    # Hidden paths -> upload / sensitive exposure / privesc (ignoring size-0 WAF 403 blocks)
    sensitive_exposure = []
    seen_sensitive = set()
    for hp in hidden_paths or []:
        p = hp.get("path", "") or hp.get("url", "")
        u = hp.get("url", "")
        st = hp.get("status", 0)
        sz = hp.get("size", 0)
        is_empty_403 = (st == 403 and (sz == 0 or str(sz).strip() in ("", "0", "0B")))
        if st in (200, 201, 204, 206, 301, 302, 307, 401, 403) and not is_empty_403:
            key = p or u
            if key and key not in seen_sensitive:
                seen_sensitive.add(key)
                sensitive_exposure.append({"path": p, "url": u, "status": st})
        if _UPLOAD_KW_RE.search(p) and not is_empty_403:
            upload.append({"url": u or p, "method": "POST", "params": []})

    # PII & Sensitive Endpoints (من Katana + dirsearch) ➔ إضافة تلقائية لـ Sensitive Exposure و IDOR
    pii_sensitive = []
    seen_pii = set()
    seen_idor_urls = {x.get("url") for x in idor if x.get("url")}

    def _register_pii_candidate(full_u: str, path_only: str, source: str, method: str, params: list, status: int | None = None):
        reasons = _match_pii_sensitive(full_u or path_only)
        if not reasons:
            return
        dedup_key = full_u or path_only
        if dedup_key not in seen_pii:
            seen_pii.add(dedup_key)
            pii_sensitive.append({
                "url": full_u,
                "path": path_only,
                "source": source,
                "status": status,
                "reasons": reasons,
            })
        exp_key = path_only or full_u
        if exp_key and exp_key not in seen_sensitive:
            seen_sensitive.add(exp_key)
            sensitive_exposure.append({
                "path": path_only or full_u,
                "url": full_u,
                "status": status,
                "reasons": reasons,
            })
        if (
            ("pii_api_path" in reasons or _PII_IDOR_HINT_RE.search(full_u or path_only))
            and full_u
            and full_u not in seen_idor_urls
        ):
            seen_idor_urls.add(full_u)
            idor.append({"url": full_u, "method": method, "params": params, "pii_hint": True})

    for item in crawled_urls or []:
        raw_u = item.get("url", "")
        if not raw_u or not _is_host_in_scope(raw_u, norm_allowed, passive_domain):
            continue
        parsed = urlparse(raw_u)
        q_params = list(parse_qs(parsed.query, keep_blank_values=True).keys())
        form_fields = [f for f in (item.get("fields") or []) if isinstance(f, str)]
        all_params = list(dict.fromkeys(q_params + form_fields))
        _register_pii_candidate(raw_u, parsed.path, "katana", item.get("method", "GET"), all_params)

    for hp in hidden_paths or []:
        st = hp.get("status", 0)
        sz = hp.get("size", 0)
        if st == 404 or (st == 403 and (sz == 0 or str(sz).strip() in ("", "0", "0B"))):
            continue
        full_u = hp.get("url", "")
        path_only = hp.get("path") or (urlparse(full_u).path if full_u else "")
        _register_pii_candidate(full_u or path_only, path_only, "dirsearch", "GET", [], status=st)

    # Auth / JWT / Secrets (from SecretFinder + Triage)
    auth_tokens = list(js_secrets or [])
    if intel_brief:
        for sec in intel_brief.get("exposed_secrets", []):
            auth_tokens.append({
                "type": sec.get("title", "PassiveSecret"),
                "value": sec.get("evidence", "")[:120],
                "file": sec.get("location", ""),
                "source": "passive_triage",
            })

    csp_flaw = bool(
        intel_brief
        and intel_brief.get("defense_profile", {}).get("csp", {}).get("allows_unsafe_inline")
    )

    cors_list = [u.get("url") for u in (live_urls or []) if u.get("url")]
    for item in crawled_urls or []:
        cu = (item.get("url") or "").strip()
        if cu and _is_host_in_scope(cu, norm_allowed, passive_domain) and re.search(r"/(?:api|rest|graphql)/", cu, re.I):
            cors_list.append(cu)
    cors_list = list(dict.fromkeys(cors_list))

    return {
        "idor": idor[:30],
        "sqli": sqli[:30],
        "xss": {
            "candidates": xss[:30],
            "csp_allows_unsafe_inline": csp_flaw,
        },
        "ssrf": ssrf[:20],
        "path_traversal_lfi": lfi[:20],
        "cmd_injection_ssti": cmdi[:20],
        "file_upload": upload[:20],
        "business_logic": biz_logic[:20],
        "sensitive_exposure_privesc": sensitive_exposure[:40],
        "pii_and_sensitive_endpoints": pii_sensitive[:40],
        "auth_jwt_tokens": auth_tokens[:30],
        "cors_targets": cors_list[:40],
    }


def build_graph_seed(report: dict) -> dict:
    """بيحضّر Nodes/Edges جاهزة لـ Neo4j (Layer 3)."""
    nodes, edges = [], []
    scope = report["scope"]
    host = scope.get("active_host")
    surf = report["attack_surface"]

    if host:
        hid = f"host:{host}"
        nodes.append({"id": hid, "label": "Host", "props": {"address": host}})
        for s in surf.get("services", []):
            nodes.append({"id": s["id"], "label": "Service", "props": {
                "port": s["port"], "protocol": s["protocol"], "service": s["service"],
                "product": s["product"], "version": s["version"],
                "version_known": s["version_known"],
                "version_min": (s.get("version_range") or {}).get("min"),
                "version_max": (s.get("version_range") or {}).get("max"),
                "match_confidence": s["match_confidence"],
                "cve_lookup_key": s["cve_lookup_key"],
            }})
            edges.append({"src": hid, "dst": s["id"], "type": "HAS_SERVICE"})

    url = scope.get("active_url")
    wid = f"web:{url}" if url else ""
    if url:
        nodes.append({"id": wid, "label": "WebApp", "props": {"url": url}})
        if host:
            edges.append({"src": f"host:{host}", "dst": wid, "type": "HOSTS_WEBAPP"})
        for t in surf.get("web_technologies", []):
            tid = f"tech:{t['name'].lower()}"
            nodes.append({"id": tid, "label": "Technology",
                        "props": {"name": t["name"], "version": t.get("version", "")}})
            edges.append({"src": wid, "dst": tid, "type": "USES_TECH"})

    dom = scope.get("passive_domain")
    did = f"domain:{dom}" if dom else ""
    if dom:
        nodes.append({"id": did, "label": "Domain", "props": {"name": dom}})
        for sub in surf.get("subdomains", {}).get("sensitive", []):
            sid = f"subdomain:{sub}"
            nodes.append({"id": sid, "label": "Subdomain",
                        "props": {"name": sub, "sensitive": True}})
            edges.append({"src": did, "dst": sid, "type": "HAS_SUBDOMAIN"})

    # 🆕 Live URLs من httpx
    live_by_origin = {}
    for lu in (surf.get("live_urls", {}) or {}).get("urls", [])[:50]:
        lu_url = lu.get("url")
        if not lu_url:
            continue
        lid = f"live:{_short_id(lu_url)}"
        parsed_lu = urlparse(lu_url)
        lu_host = (parsed_lu.hostname or "").lower()
        if parsed_lu.scheme and parsed_lu.netloc:
            live_by_origin[f"{parsed_lu.scheme}://{parsed_lu.netloc}".lower()] = lid
        nodes.append({
            "id": lid,
            "label": "LiveURL",
            "props": {
                "url": lu_url,
                "status_code": lu.get("status_code"),
                "title": lu.get("title", ""),
                "technologies": lu.get("technologies", []),
                "hostname": lu_host,
            },
        })
        if dom and (lu_host == dom.lower() or lu_host.endswith("." + dom.lower())):
            sub_node = f"subdomain:{lu_host}"
            src_node = sub_node if any(n["id"] == sub_node for n in nodes) else did
            edges.append({"src": src_node, "dst": lid, "type": "IS_LIVE_URL"})
        elif wid:
            edges.append({"src": wid, "dst": lid, "type": "IS_LIVE_URL"})

    # 🆕 Endpoints & Parameters من Katana
    crawled = surf.get("crawled_urls", {}) or {}
    endpoint_items = crawled.get("endpoints", [])
    # Prioritize parameterized / POST endpoints for Neo4j clarity
    prioritized_eps = [
        e for e in endpoint_items
        if "?" in e.get("url", "") or e.get("method") == "POST" or e.get("fields")
    ] + [
        e for e in endpoint_items
        if "?" not in e.get("url", "") and e.get("method") != "POST" and not e.get("fields")
    ]
    for ep in prioritized_eps[:100]:
        ep_url = ep.get("url", "")
        if not ep_url:
            continue
        ep_method = ep.get("method", "GET")
        eid = f"endpoint:{_short_id(f'{ep_method}:{ep_url}')}"
        nodes.append({
            "id": eid,
            "label": "Endpoint",
            "props": {"url": ep_url, "method": ep_method},
        })
        parsed_ep = urlparse(ep_url)
        ep_origin = f"{parsed_ep.scheme}://{parsed_ep.netloc}".lower() if parsed_ep.scheme and parsed_ep.netloc else ""
        src_ep = live_by_origin.get(ep_origin) or wid
        if src_ep:
            edges.append({"src": src_ep, "dst": eid, "type": "HAS_ENDPOINT"})
        ep_params = list(parse_qs(parsed_ep.query, keep_blank_values=True).keys()) + [
            f for f in (ep.get("fields") or []) if isinstance(f, str)
        ]
        for pname in dict.fromkeys(ep_params):
            pid = f"param:{pname.lower()}"
            nodes.append({
                "id": pid,
                "label": "Parameter",
                "props": {"name": pname, "attack_classes": _infer_param_attacks(pname)},
            })
            edges.append({"src": eid, "dst": pid, "type": "HAS_PARAM"})

    # 🆕 HiddenPaths من dirsearch
    hidden = surf.get("hidden_paths", {}) or {}
    for hp in hidden.get("interesting_paths", [])[:50]:
        hp_path = hp.get("path") or hp.get("url", "")
        hp_url = hp.get("url", "")
        if not hp_path and not hp_url:
            continue
        hpid = f"hidden:{_short_id(hp_url or hp_path)}"
        nodes.append({
            "id": hpid,
            "label": "HiddenPath",
            "props": {
                "path": hp_path,
                "url": hp_url,
                "status": hp.get("status", 0),
                "size": hp.get("size", 0),
            },
        })
        parsed_hp = urlparse(hp_url) if hp_url else None
        hp_origin = (
            f"{parsed_hp.scheme}://{parsed_hp.netloc}".lower()
            if parsed_hp and parsed_hp.scheme and parsed_hp.netloc else ""
        )
        src_hp = live_by_origin.get(hp_origin) or wid
        if src_hp:
            edges.append({"src": src_hp, "dst": hpid, "type": "EXPOSES_PATH"})

    # 🆕 Secrets من SecretFinder (Level 2)
    js_sec = surf.get("js_secrets", {}) or {}
    for sec in js_sec.get("secrets", [])[:50]:
        sec_key = f"{sec.get('type', '')}:{sec.get('file', '')}:{sec.get('value', '')[:20]}"
        sid = f"secret:sf:{_short_id(sec_key)}"
        nodes.append({
            "id": sid,
            "label": "Secret",
            "props": {
                "title": sec.get("type", "JS Secret"),
                "severity": "high",
                "location": sec.get("file", ""),
                "source": "secretfinder",
            },
        })
        if wid:
            edges.append({"src": wid, "dst": sid, "type": "EXPOSES_SECRET"})

    # إثراء الـ Graph من الـ Intel Brief (Layer 1 Passive Secrets & SANs & Defense Flaws)
    brief = report.get("intel_brief")
    if brief:
        for sec in brief.get("exposed_secrets", []):
            sid = f"secret:{sec.get('id') or _short_id(sec.get('title', ''))}"
            nodes.append({
                "id": sid,
                "label": "Secret",
                "props": {
                    "title": sec.get("title", ""),
                    "severity": sec.get("severity", "high"),
                    "location": sec.get("location", ""),
                    "poc": sec.get("poc", ""),
                    "source": "passive_triage",
                }
            })
            if wid:
                edges.append({"src": wid, "dst": sid, "type": "EXPOSES_SECRET"})

        dp = brief.get("defense_profile", {})
        if dp.get("csp", {}).get("allows_unsafe_inline") and wid:
            flaw_id = "flaw:csp_unsafe_inline"
            nodes.append({
                "id": flaw_id,
                "label": "DefenseFlaw",
                "props": {"name": "CSP allows unsafe-inline", "severity": "high", "enables": "XSS"},
            })
            edges.append({"src": wid, "dst": flaw_id, "type": "HAS_DEFENSE_FLAW"})
        if dp.get("csp", {}).get("allows_unsafe_eval") and wid:
            flaw_id = "flaw:csp_unsafe_eval"
            nodes.append({
                "id": flaw_id,
                "label": "DefenseFlaw",
                "props": {"name": "CSP allows unsafe-eval", "severity": "high", "enables": "XSS"},
            })
            edges.append({"src": wid, "dst": flaw_id, "type": "HAS_DEFENSE_FLAW"})
        if dp.get("hsts", {}).get("configured") is False and wid:
            flaw_id = "flaw:hsts_missing"
            nodes.append({
                "id": flaw_id,
                "label": "DefenseFlaw",
                "props": {"name": "HSTS header missing", "severity": "medium", "enables": "SSLStrip/MITM"},
            })
            edges.append({"src": wid, "dst": flaw_id, "type": "HAS_DEFENSE_FLAW"})
        if dp.get("cors_issues") and wid:
            flaw_id = "flaw:cors_policy"
            nodes.append({
                "id": flaw_id,
                "label": "DefenseFlaw",
                "props": {"name": f"CORS findings ({len(dp['cors_issues'])})", "severity": "high", "enables": "CrossOriginRead"},
            })
            edges.append({"src": wid, "dst": flaw_id, "type": "HAS_DEFENSE_FLAW"})
        if dp.get("weak_cookies") and wid:
            flaw_id = "flaw:weak_cookies"
            nodes.append({
                "id": flaw_id,
                "label": "DefenseFlaw",
                "props": {"name": f"Weak cookie flags ({len(dp['weak_cookies'])})", "severity": "medium", "enables": "SessionHijack"},
            })
            edges.append({"src": wid, "dst": flaw_id, "type": "HAS_DEFENSE_FLAW"})

        for san in brief.get("discovered_domains", {}).get("san_clean", []):
            did_san = f"domain:{san}"
            nodes.append({"id": did_san, "label": "Domain", "props": {"name": san, "source": "ssl_san"}})
            if dom and did_san != f"domain:{dom}":
                edges.append({"src": f"domain:{dom}", "dst": did_san, "type": "SHARED_CERT_SAN"})

    for n in nodes:
        if n["label"] in ("Domain", "Subdomain"):
            fam = f"passive:{scope.get('passive_domain') or 'local_triage'}"
        elif n["label"] == "LiveURL" and dom and (
            n["props"].get("hostname", "") == dom.lower()
            or n["props"].get("hostname", "").endswith("." + dom.lower())
        ):
            fam = f"passive:{scope.get('passive_domain')}"
        else:
            fam = f"active:{host or url or 'unknown'}"
        n["props"]["asset_family"] = fam

    uniq = {n["id"]: n for n in nodes}
    # Deduplicate edges
    uniq_edges = []
    seen_edges = set()
    for e in edges:
        ekey = (e["src"], e["dst"], e["type"])
        if ekey not in seen_edges:
            seen_edges.add(ekey)
            uniq_edges.append(e)

    return {"nodes": list(uniq.values()), "edges": uniq_edges}


def validate_unified(report: dict):
    """Error Handling بالـ status: errors توقف، warnings تتسجل بصدق."""
    errors, warnings = [], []
    scope = report.get("scope", {})
    art_status = report.get("artifact_status", {})

    for k in ("run_id", "scope", "attack_surface", "counts"):
        if k not in report:
            errors.append(f"missing key: {k}")

    if scope.get("active_host") and art_status.get("nmap") != "success":
        errors.append("nmap artifact missing/failed")
    if scope.get("active_url") and art_status.get("whatweb") != "success":
        errors.append("whatweb artifact missing/failed")

    if scope.get("active_host") and report["counts"].get("services", 0) == 0:
        warnings.append("nmap returned 0 ports (target down?)")
    if scope.get("active_url") and report["counts"].get("web_technologies", 0) == 0:
        warnings.append("whatweb returned 0 technologies")
    if art_status.get("subfinder") == "skipped":
        warnings.append("subfinder skipped (no passive domain)")

    for tool_name in ("httpx", "katana", "dirsearch", "secretfinder"):
        st = art_status.get(tool_name)
        if st and st not in ("success", "skipped"):
            warnings.append(f"{tool_name} status={st} (web recon incomplete)")

    no_ver = [s for s in report["attack_surface"]["services"]
              if s.get("match_confidence") == "product_only"]
    ranged = [s for s in report["attack_surface"]["services"]
              if s.get("version_range")]
    if no_ver:
        warnings.append(f"{len(no_ver)} services without version (product-only CVE matching)")
    if ranged:
        warnings.append(f"{len(ranged)} services with version range (interval CVE matching)")

    if len(report.get("asset_families", [])) > 1:
        warnings.append("multiple asset families in one run (kept as separate subgraphs)")
    return errors, warnings


def build_unified_recon(run_id: str, scope: dict, stages: list, intel_brief: dict = None) -> dict:
    has_host = bool(scope.get("active_host"))
    has_url = bool(scope.get("active_url"))
    has_dom = bool(scope.get("passive_domain"))
    stage_map = {s["stage"]: s["status"] for s in stages}

    nmap = fetch_artifact(run_id, "nmap.json") if has_host else {"ok": False, "status": "skipped", "data": {}}
    web = fetch_artifact(run_id, "whatweb.json") if has_url else {"ok": False, "status": "skipped", "data": {}}
    sub = (fetch_artifact(run_id, "subfinder_summary.json")
           if has_dom else {"ok": False, "status": "skipped", "data": {}})

    httpx_res = _fetch_tool_result(
        run_id, "httpx_summary.json", "httpx.json",
        enabled=(stage_map.get("httpx", "skipped") != "skipped"),
    )
    katana_res = _fetch_tool_result(
        run_id, "katana_summary.json", "katana.json",
        enabled=(stage_map.get("Katana", "skipped") != "skipped"),
    )
    dirsearch_res = _fetch_tool_result(
        run_id, "dirsearch_summary.json", "dirsearch.json",
        enabled=(stage_map.get("dirsearch", "skipped") != "skipped"),
    )
    secrets_res = _fetch_tool_result(
        run_id, "secrets_summary.json", "secrets.json",
        enabled=(stage_map.get("SecretFinder", "skipped") != "skipped"),
    )

    host = scope.get("active_host", "")
    services = [_service_entry(host, p) for p in (nmap["data"] or {}).get("open_ports", [])]
    techs = (web["data"] or {}).get("web_technologies") or [
        {"name": t, "version": "", "version_known": False}
        for t in (web["data"] or {}).get("web_fingerprints", [])]
    subs = {
        "total": (sub["data"] or {}).get("total_count", 0),
        "sensitive_count": (sub["data"] or {}).get("sensitive_count", 0),
        "sensitive": (sub["data"] or {}).get("sensitive_findings", []),
        "full_data_path": (sub["data"] or {}).get("full_data_path", ""),
    }

    if has_dom:
        sens_all = fetch_artifact(run_id, "subfinder_sensitive.json")
        if sens_all["ok"] and isinstance(sens_all["data"], list):
            subs["sensitive"] = sens_all["data"]
            subs["sensitive_count"] = len(sens_all["data"])

    # Structured new recon blocks
    httpx_data = httpx_res["data"] or {}
    live_list = httpx_res["full_data"] or httpx_data.get("live_urls", [])
    live_urls_block = {
        "total_probed": httpx_data.get("probed_targets", httpx_data.get("total_targets", 0)),
        "live_count": httpx_data.get("live_count", len(live_list)),
        "urls": live_list[:100],
        "full_data_path": httpx_data.get("full_data_path", ""),
    }

    katana_data = katana_res["data"] or {}
    crawled_list = katana_res["full_data"] or katana_data.get("sample_urls", [])
    crawled_block = {
        "total_urls": katana_data.get("total_urls", len(crawled_list)),
        "urls_with_params": katana_data.get("urls_with_params", 0),
        "forms_count": katana_data.get("forms_count", 0),
        "unique_param_names": katana_data.get("unique_param_names", []),
        "js_files": katana_data.get("js_files", []),
        "endpoints": crawled_list[:200],
        "full_data_path": katana_data.get("full_data_path", ""),
    }

    dir_data = dirsearch_res["data"] or {}
    dir_full = dirsearch_res["full_data"]
    if dir_full:
        interesting_dirs = [
            {
                "path": r.get("path") or urlparse(r.get("url", "")).path,
                "url": r.get("url", ""),
                "status": r.get("status", 0),
                "size": r.get("size", r.get("content-length", 0)),
            }
            for r in dir_full
            if isinstance(r, dict) and r.get("status") in (200, 201, 204, 206, 301, 302, 307, 401, 403)
        ]
    else:
        interesting_dirs = dir_data.get("interesting_paths", [])
    hidden_paths_block = {
        "total_paths": dir_data.get("total_paths", len(dir_full)),
        "interesting_count": dir_data.get("interesting_count", len(interesting_dirs)),
        "interesting_paths": interesting_dirs[:100],
        "sensitive_paths": dir_data.get("sensitive_paths", []),
        "full_data_path": dir_data.get("full_data_path", ""),
    }

    sec_data = secrets_res["data"] or {}
    sec_list = secrets_res["full_data"] or sec_data.get("secrets", [])
    js_secrets_block = {
        "secrets_count": sec_data.get("secrets_count", len(sec_list)),
        "secret_types": sec_data.get("secret_types", {}),
        "secrets": sec_list[:100],
        "full_data_path": sec_data.get("full_data_path", ""),
    }

    allowed_hosts = set()
    if scope.get("active_url"):
        ah = (urlparse(scope["active_url"]).hostname or "").lower().rstrip(".")
        if ah:
            allowed_hosts.add(ah)
    if scope.get("active_host"):
        allowed_hosts.add(str(scope["active_host"]).strip().lower().rstrip("."))
    for lu in live_list or []:
        lh = (urlparse((lu or {}).get("url", "")).hostname or "").lower().rstrip(".")
        if lh:
            allowed_hosts.add(lh)
    for san in scope.get("discovered_sans") or []:
        if san:
            allowed_hosts.add(str(san).strip().lower().rstrip("."))

    attack_targets = classify_web_attack_targets(
        crawled_urls=crawled_list,
        hidden_paths=interesting_dirs,
        js_secrets=sec_list,
        live_urls=live_list,
        intel_brief=intel_brief,
        allowed_hosts=allowed_hosts,
        passive_domain=scope.get("passive_domain", ""),
    )

    exposure_notes = [f"{s['product']} exposed on port {s['port']}"
                      for s in services if s["service"] in {"mysql", "mariadb", "ftp", "telnet"}]

    if intel_brief:
        for sec in intel_brief.get("exposed_secrets", []):
            exposure_notes.append(f"EXPOSED SECRET (Passive): {sec.get('title')} in {sec.get('location')}")
        if intel_brief.get("defense_profile", {}).get("csp", {}).get("allows_unsafe_inline"):
            exposure_notes.append("DEFENSE FLAW: CSP allows 'unsafe-inline' (XSS viable)")

    for sec in sec_list[:10]:
        exposure_notes.append(f"JS SECRET ({sec.get('type')}): found in {sec.get('file')}")
    for sp in hidden_paths_block["sensitive_paths"][:10]:
        exposure_notes.append(f"SENSITIVE PATH [{sp.get('status')}]: {sp.get('path') or sp.get('url')}")

    report = {
        "run_id": run_id,
        "scope": scope,
        "stage_status": stage_map,
        "artifact_status": {
            "nmap": nmap["status"],
            "whatweb": web["status"],
            "subfinder": sub["status"],
            "httpx": httpx_res["status"],
            "katana": katana_res["status"],
            "dirsearch": dirsearch_res["status"],
            "secretfinder": secrets_res["status"],
        },
        "attack_surface": {
            "host": host,
            "services": services,
            "web_technologies": techs,
            "subdomains": subs,
            "live_urls": live_urls_block,
            "crawled_urls": crawled_block,
            "hidden_paths": hidden_paths_block,
            "js_secrets": js_secrets_block,
            "web_attack_targets": attack_targets,
        },
        "counts": {
            "services": len(services),
            "web_technologies": len(techs),
            "subdomains": subs["total"],
            "sensitive_subdomains": subs["sensitive_count"],
            "live_urls": live_urls_block["live_count"],
            "crawled_urls": crawled_block["total_urls"],
            "urls_with_params": crawled_block["urls_with_params"],
            "forms": crawled_block["forms_count"],
            "unique_params": len(crawled_block["unique_param_names"]),
            "hidden_interesting_paths": hidden_paths_block["interesting_count"],
            "pii_sensitive_endpoints": len(attack_targets.get("pii_and_sensitive_endpoints", [])),
            "js_secrets": js_secrets_block["secrets_count"],
            "exposed_secrets": len(intel_brief.get("exposed_secrets", [])) if intel_brief else 0,
            "san_domains": len(intel_brief.get("discovered_domains", {}).get("san_clean", [])) if intel_brief else 0,
        },
        "exposure_notes": exposure_notes,
    }
    if intel_brief:
        report["intel_brief"] = intel_brief
    report["graph_seed"] = build_graph_seed(report)
    report["asset_families"] = sorted(
        {n["props"].get("asset_family") for n in report["graph_seed"]["nodes"]})
    errors, warnings = validate_unified(report)
    report["validation"] = {
        "errors": errors, "warnings": warnings,
        "overall": "failed" if errors else ("success_with_warnings" if warnings else "success"),
    }
    return report


def save_unified(report: dict) -> str:
    run_dir = os.path.expanduser(f"~/mega_runs/{report['run_id']}")
    os.makedirs(run_dir, exist_ok=True)
    path = os.path.join(run_dir, "unified_recon.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    return path
