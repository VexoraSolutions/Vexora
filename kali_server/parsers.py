import base64
import json
import subprocess
import xmltodict
import os
import re
import shutil
import sys
import time
import uuid
from collections import Counter
from html.parser import HTMLParser
from urllib.parse import urlparse, parse_qs, urljoin

RUNS_BASE = os.path.expanduser("~/mega_runs")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_\-]+$")


def validate_run_id(run_id: str) -> bool:
    return bool(run_id and _RUN_ID_RE.fullmatch(run_id))


def _ensure_run_dir(run_id: str) -> tuple[str, str, str]:
    """Returns (run_id, run_dir, error). Rejects path-traversal run_id values."""
    if not run_id:
        run_id = f"recon_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    if not validate_run_id(run_id):
        return run_id, "", f"Invalid run_id: {run_id!r}"
    base = os.path.realpath(os.path.expanduser(RUNS_BASE))
    run_dir = os.path.realpath(os.path.join(base, run_id))
    if os.path.commonpath([run_dir, base]) != base:
        return run_id, "", f"Invalid run_id path: {run_id!r}"
    os.makedirs(run_dir, exist_ok=True)
    return run_id, run_dir, ""

# =========================================================
# 1. دوال التشغيل (Execution Functions)
# =========================================================
def run_nmap_scan(target: str) -> dict:
    """Execute Nmap and return parsed results."""
    try:
        result = subprocess.run(
            ["nmap", "-sV", "-oX", "-", target],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180
        )
        return parse_nmap_xml(result.stdout, target)
    except subprocess.TimeoutExpired:
        return {"target_host": target, "open_ports": [], "error": "Nmap timed out"}
    except FileNotFoundError:
        return {"target_host": target, "open_ports": [], "error": "Nmap not installed"}
    except Exception as e:
        return {"target_host": target, "open_ports": [], "error": str(e)}


def run_whatweb_scan(target: str) -> dict:
    """Execute WhatWeb and return parsed results."""
    try:
        result = subprocess.run(
            ["whatweb", "--log-json=-", target],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120
        )
        return parse_whatweb_json(result.stdout, target)
    except subprocess.TimeoutExpired:
        return {"target_url": target, "web_fingerprints": [], "error": "WhatWeb timed out"}
    except FileNotFoundError:
        return {"target_url": target, "web_fingerprints": [], "error": "WhatWeb not installed"}
    except Exception as e:
        return {"target_url": target, "web_fingerprints": [], "error": str(e)}


def run_nuclei_scan(target: str, template: str = "") -> dict:
    """Execute Nuclei and return parsed results."""
    try:
        args = ["nuclei", "-target", target, "-jsonl", "-silent"]
        if template:
            args.extend(["-t", template])
        result = subprocess.run(
            args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300
        )
        return parse_nuclei_jsonl(result.stdout, target)
    except subprocess.TimeoutExpired:
        return {"target_url": target, "confirmed_findings": [], "error": "Nuclei timed out"}
    except FileNotFoundError:
        return {"target_url": target, "confirmed_findings": [], "error": "Nuclei not installed"}
    except Exception as e:
        return {"target_url": target, "confirmed_findings": [], "error": str(e)}

# خريطة أسماء موحّدة عشان CVE matching يبقى صح
_SERVICE_ALIASES = {
    "apache httpd": "apache",
    "postgresql db": "postgresql",
    "samba smbd": "samba",
    "postfix smtpd": "postfix",
    "exim smtpd": "exim",
    "dovecot pop3d": "dovecot",
    "dovecot imapd": "dovecot",
    "pure-ftpd": "pure-ftpd",
    "proftpd": "proftpd",
    "openssh": "openssh",
    "apache": "apache",
    "exim": "exim",
    "dovecot": "dovecot",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "uvicorn": "uvicorn",
    "nginx": "nginx",
}


def _resolve_product(raw: str, service: str) -> str:
    low = (raw or "").lower()
    for key, canon in _SERVICE_ALIASES.items():
        if low.startswith(key):
            return canon
    if raw and not re.match(r"^\d", raw):
        return raw.split()[0].lower()
    svc = (service or "").strip().lower()
    return _SERVICE_ALIASES.get(svc, svc)


def normalize_service(service: str, version: str) -> dict:
    raw = (version or "").strip()
    base = {"product": _resolve_product(raw, service), "version": "",
            "version_known": False, "version_range": None,
            "match_confidence": "product_only", "raw": raw}

    # 1) فخ MariaDB
    m = re.search(r"5\.5\.5-(\d+(?:\.\d+)+)-mariadb", raw, re.I)
    if m:
        base.update(product="mariadb", version=m.group(1),
                    version_known=True, match_confidence="version_exact")
        return base

    # 2) نطاق دقيق: 8.3.0 - 8.3.7
    rng = re.search(r"(\d+(?:\.\d+)+)\s*-\s*(\d+(?:\.\d+)+)", raw)
    if rng:
        base.update(version_range={"min": rng.group(1), "max": rng.group(2)},
                    match_confidence="version_range")
        return base

    # 3) نطاق تقريبي: 3.X - 4.X
    approx = re.search(r"(\d+)\.[xX]\s*-\s*(\d+)\.[xX]", raw)
    if approx:
        base.update(version_range={"min": approx.group(1), "max": approx.group(2),
                                   "approx": True},
                    match_confidence="version_range_major")
        return base

    # 4) إصدار واحد
    vm = re.search(r"\b(\d+(?:\.\d+)+[A-Za-z0-9.]*)", raw)
    if vm:
        base.update(version=re.split(r"[-+]", vm.group(1))[0],
                    version_known=True, match_confidence="version_exact")
    return base
    
    
    
def normalize_tech_version(ver: str) -> str:
    """PHP 5.2.4-2ubuntu5.10 → 5.2.4"""
    m = re.match(r"^(\d+(?:\.\d+)*)", (ver or "").strip())
    return m.group(1) if m else ""
# =========================================================
# 2. دوال التحليل (Parsing Functions) - كما هي من زمايلك
# =========================================================
def parse_nmap_xml(xml_string: str, target_host: str) -> dict:
    try:
        data = xmltodict.parse(xml_string)
        open_ports = []
        raw_hosts = (data.get("nmaprun") or {}).get("host", [])
        hosts = raw_hosts if isinstance(raw_hosts, list) else ([raw_hosts] if isinstance(raw_hosts, dict) else [])
        for host_data in hosts:
            if not isinstance(host_data, dict):
                continue
            ports = (host_data.get("ports") or {}).get("port", [])
            if isinstance(ports, dict):
                ports = [ports]
            for p in ports:
                if not isinstance(p, dict):
                    continue
                if (p.get("state") or {}).get("@state") == "open":
                    srv = p.get("service") or {}
                    prod = srv.get("@product", "") or ""
                    ver = srv.get("@version", "") or ""
                    version_str = f"{prod} {ver}".strip()
                    norm = normalize_service(srv.get("@name", ""), version_str)
                    open_ports.append({
                        "port": int(p.get("@portid", 0)),
                        "protocol": p.get("@protocol", "tcp"),
                        "service": srv.get("@name", "unknown"),
                        "version": version_str if version_str else None,
                        "product": norm["product"],
                        "version_normalized": norm["version"],
                        "version_known": norm["version_known"],
                        "version_range": norm["version_range"],
                        "match_confidence": norm["match_confidence"],
                    })
        return {"target_host": target_host, "open_ports": open_ports}
    except Exception as e:
        return {"target_host": target_host, "open_ports": [], "error": str(e)}


def parse_whatweb_json(raw_json_str: str, target_url: str) -> dict:
    try:
        raw_json_str = raw_json_str.strip()
        if not raw_json_str:
            return {"target_url": target_url, "web_fingerprints": [], "web_technologies": []}
        try:
            items = json.loads(raw_json_str)
        except json.JSONDecodeError:
            items = []
            for line in raw_json_str.splitlines():
                line = line.strip()
                if line:
                    try:
                        items.append(json.loads(line))
                    except Exception:
                        continue
        if isinstance(items, dict):
            items = [items]

        # فلتر الضوضاء (plugins عامّة مش تقنيات بإصدارات)
        NOISE = {"Title", "IP", "Country", "HTML5", "HTTPServer", "Script",
         "UncommonHeaders", "X-UA-Compatible", "X-Powered-By",
         "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection",
         "Strict-Transport-Security", "Content-Security-Policy"}

        tech_list = []
        structured = []
        for item in items:
            plugins = item.get("plugins", {})
            for plugin_name, details in plugins.items():
                if plugin_name in NOISE or not isinstance(details, dict):
                    continue
                raw_versions = details.get("version")
                versions = raw_versions if isinstance(raw_versions, list) else ([str(raw_versions)] if raw_versions else [])
                ver = str(versions[0]) if versions else ""
                tech_list.append(f"{plugin_name} {ver}".strip())
                norm_ver = normalize_tech_version(ver)
                structured.append({"name": plugin_name,
                                   "version": norm_ver,
                                   "version_raw": ver,
                                   "version_known": bool(norm_ver)})
        return {
            "target_url": target_url,
            "web_fingerprints": sorted(list(set(tech_list))),   # القديم زي ما هو
            "web_technologies": structured,                     # جديد منظم
        }
    except Exception as e:
        return {"target_url": target_url, "web_fingerprints": [],
                "web_technologies": [], "error": str(e)}


def parse_nuclei_jsonl(jsonl_lines: str, target_url: str) -> dict:
    findings = []
    for line in jsonl_lines.strip().splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            info = obj.get("info", {})
            findings.append({
                "vuln_id": obj.get("template-id", "unknown"),
                "confirmed": True,
                "validation_tool": "nuclei",
                "severity": info.get("severity", "info"),
                "matched_url": obj.get("matched-at", target_url),
                "safe_poc_evidence": (
                    obj.get("matcher-name")
                    or info.get("name", "Matched template")
                ),
            })
        except Exception:
            continue

    return {"target_url": target_url, "confirmed_findings": findings}
    
    
def run_subfinder_scan(target: str, run_id: str = "") -> dict:
    """
    Runs Subfinder for a target domain.
    Saves ALL subdomains to ~/mega_runs/<run_id>/subfinder.json
    Returns a smart summary for the LLM.
    """
    run_id, run_dir, err = _ensure_run_dir(run_id)
    if err:
        return {"run_id": run_id, "target_domain": target, "error": err, "status": "failed"}

    # تنظيف الـ target
    domain = target.replace("http://", "").replace("https://", "")
    domain = domain.split("/")[0].split(":")[0].strip()

    # تجهيز فولدر الجلسة (Persistent)
    full_path = os.path.join(run_dir, "subfinder.json")

    try:
        cmd = ["subfinder", "-d", domain, "-all", "-silent", "-json"]
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=240)
        if result.returncode != 0 and not result.stdout.strip():
            # Graceful fallback for older subfinder builds that might reject -all
            result = subprocess.run(
                ["subfinder", "-d", domain, "-silent", "-json"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180
            )

        subdomains = {}
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                host = data.get("host", "").strip()
                if host:
                    subdomains[host] = {
                        "subdomain": host,
                        "source": data.get("source", "unknown")
                    }
            except json.JSONDecodeError:
                subdomains[line] = {"subdomain": line, "source": "unknown"}

        all_subdomains = list(subdomains.values())

        # حفظ البيانات الكاملة
        try:
            with open(full_path, "w") as f:
                json.dump(all_subdomains, f, indent=2)
        except Exception as e:
            return {
                "target_domain": domain,
                "error": f"Failed to save full data: {str(e)}",
                "status": "save_failed"
            }

        # Patterns
        prefixes = Counter()
        dom_suffix = f".{domain.lower()}"
        for s in all_subdomains:
            sub_low = s["subdomain"].lower()
            host = sub_low[:-len(dom_suffix)] if sub_low.endswith(dom_suffix) else ("" if sub_low == domain.lower() else sub_low)
            if host:
                prefixes[host.split(".")[0]] += 1

        # ✅ Fix: استخدام regex بدل substring matching
        # عشان "latest" ميتلقطش كـ "test"
        sensitive_keywords = [
            "admin", "dev", "staging", "test", "internal", "private",
            "jenkins", "gitlab", "grafana", "kibana", "backup", "backups",
            "db", "database", "mysql", "redis", "mongo", "api", "dashboard",
            "portal", "vpn", "mail", "smtp", "ftp", "corp"
        ]
        sensitive_findings = [
            s["subdomain"] for s in all_subdomains
            if any(
                re.search(r'(?<![a-z])' + re.escape(kw), s["subdomain"].lower())
                for kw in sensitive_keywords
            )
        ]
        
        sens_path = os.path.join(run_dir, "subfinder_sensitive.json")
        try:
            with open(sens_path, "w") as f:
                json.dump(sensitive_findings, f, indent=2)
        except Exception:
            sens_path = ""

        return {
            "target_domain": domain,
            "run_id": run_id,
            "total_count": len(all_subdomains),
            "sensitive_count": len(sensitive_findings),
            "top_prefixes": dict(prefixes.most_common(15)),
            "sensitive_all_path": sens_path,
            "sensitive_findings": sensitive_findings[:30],
            "full_data_path": full_path,
            "next_step": (
                f"{len(all_subdomains)} subdomains discovered. "
                f"{len(sensitive_findings)} are sensitive. "
                f"Full list saved at {full_path}. "
                f"Use `get_subdomain_batch` to fetch them in chunks (50 per call)."
            ),
            "status": "success"
        }

    except subprocess.TimeoutExpired:
        return {"target_domain": domain, "error": "Subfinder scan timed out", "status": "timeout"}
    except FileNotFoundError:
        return {"target_domain": domain, "error": "subfinder is not installed on Kali", "status": "not_installed"}
    except Exception as e:
        return {"target_domain": domain, "error": str(e), "status": "failed"}


def read_subdomain_batch(path: str, offset: int = 0, limit: int = 50) -> dict:
    """بيقرا دفعة subdomains من ملف محفوظ (قوائم فقط)."""
    base = os.path.realpath(os.path.expanduser(RUNS_BASE))
    exp = os.path.expanduser(path)
    if ".." in exp:
        return {"error": "Path traversal detected", "status": "blocked"}
    real_path = os.path.realpath(exp)
    if os.path.commonpath([real_path, base]) != base:
        return {"error": f"Path must be under {RUNS_BASE}", "status": "blocked"}
    if not os.path.exists(real_path):
        return {"error": f"File not found: {path}", "status": "not_found"}
    try:
        with open(real_path) as f:
            data = json.load(f)
        if not isinstance(data, list):
            return {"error": "Not a list file. Use get_artifact instead.",
                    "status": "invalid_type"}
        total = len(data)
        offset = max(offset, 0)
        limit = min(max(limit, 1), 200)
        batch = data[offset: offset + limit]
        return {"total": total, "offset": offset, "returned": len(batch),
                "has_more": (offset + limit) < total,
                "subdomains": batch, "status": "success"}
    except Exception as e:
        return {"error": str(e), "status": "failed"}
        

# =========================================================
# حفظ أي Artifact في فولدر الجلسة (Persistent Storage)
# =========================================================
def persist_artifact(run_id: str, filename: str, payload: dict) -> tuple:
    """
    بيحفظ payload (dict) في ~/mega_runs/<run_id>/<filename>.
    بيرجع (run_id, path, error). لو run_id فاضي بيولّد واحد.
    """
    run_id, run_dir, err = _ensure_run_dir(run_id)
    if err:
        return run_id, "", "invalid run_id"
    path = os.path.join(run_dir, filename)
    try:
        with open(path, "w") as f:
            json.dump(payload, f, indent=2)
        return run_id, path, ""
    except Exception as e:
        return run_id, "", str(e)


# =========================================================
# قراءة أي Artifact (dict أو list) — للكود مش للـ LLM
# =========================================================
def read_artifact(path: str) -> dict:
    """
    بيقرا أي JSON محفوظ تحت ~/mega_runs/ (dict أو list).
    حماية Path Traversal بنفس منطق read_subdomain_batch.
    """
    base = os.path.realpath(os.path.expanduser(RUNS_BASE))
    exp = os.path.expanduser(path)
    if ".." in exp:
        return {"error": "Path traversal detected", "status": "blocked"}
    real = os.path.realpath(exp)
    if os.path.commonpath([real, base]) != base:
        return {"error": f"Path must be under {RUNS_BASE}", "status": "blocked"}
    if not os.path.exists(real):
        return {"error": f"File not found: {path}", "status": "not_found"}
    try:
        with open(real) as f:
            data = json.load(f)
        return {
            "path": real,
            "type": "list" if isinstance(data, list) else "dict",
            "total": len(data),
            "data": data,
            "status": "success"
        }
    except Exception as e:
        return {"error": str(e), "status": "failed"}


# =========================================================
# 3. المرحلة الثانية من الاستطلاع (httpx, Katana, dirsearch, SecretFinder)
# =========================================================
def run_httpx_scan(targets: list, run_id: str = "", max_targets: int = 50) -> dict:
    """
    يفحص حالة النطاقات/الروابط (شغالة ولا ميتة) باستخدام httpx.
    المدخل: قائمة نطاقات أو روابط.
    المخرج: Smart Summary + حفظ القائمة الكاملة في httpx.json.
    """
    run_id, run_dir, err = _ensure_run_dir(run_id)
    if err:
        return {"run_id": run_id, "live_count": 0, "live_urls": [], "error": err, "status": "failed"}

    clean_targets = list(dict.fromkeys(str(t).strip() for t in (targets or []) if t and str(t).strip()))
    if not clean_targets:
        return {"run_id": run_id, "live_count": 0, "live_urls": [], "error": "No targets provided", "status": "failed"}

    probed = clean_targets[:max(1, max_targets)]

    targets_file = os.path.join(run_dir, "httpx_targets.txt")
    with open(targets_file, "w", encoding="utf-8") as f:
        for t in probed:
            f.write(t + "\n")

    results_file = os.path.join(run_dir, "httpx.json")
    go_httpx = os.path.expanduser("~/go/bin/httpx")
    httpx_bin = (
        shutil.which("httpx-toolkit")
        or (go_httpx if os.path.isfile(go_httpx) else None)
        or ("/usr/local/bin/httpx" if os.path.isfile("/usr/local/bin/httpx") else None)
        or shutil.which("httpx")
        or "httpx"
    )

    try:
        cmd = [
            httpx_bin,
            "-l", targets_file,
            "-json", "-silent",
            "-status-code", "-title", "-tech-detect",
            "-follow-redirects",
            "-timeout", "10",
            "-rate-limit", "250",
        ]
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)

        live_urls = []
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                live_urls.append({
                    "url": data.get("url"),
                    "status_code": data.get("status_code"),
                    "title": data.get("title", ""),
                    "technologies": data.get("tech", []),
                    "content_length": data.get("content_length", 0),
                })
            except json.JSONDecodeError:
                continue

        if result.returncode != 0 and not live_urls:
            err_msg = (result.stderr or result.stdout or "").strip() or (
                f"httpx exited with code {result.returncode}"
            )
            return {
                "run_id": run_id,
                "total_targets": len(clean_targets),
                "probed_targets": len(probed),
                "error": err_msg,
                "status": "failed",
            }

        with open(results_file, "w", encoding="utf-8") as f:
            json.dump(live_urls, f, indent=2)

        return {
            "run_id": run_id,
            "total_targets": len(clean_targets),
            "probed_targets": len(probed),
            "live_count": len(live_urls),
            "live_urls": live_urls[:20],
            "full_data_path": results_file,
            "status": "success",
        }
    except subprocess.TimeoutExpired:
        return {"run_id": run_id, "error": "httpx timed out", "status": "timeout"}
    except FileNotFoundError:
        return {"run_id": run_id, "error": "httpx not installed", "status": "not_installed"}
    except Exception as e:
        return {"run_id": run_id, "error": str(e), "status": "failed"}


class _KatanaHTMLExtractor(HTMLParser):
    """Extracts <form> actions/methods/field names and parameterized <a href> links deterministically."""

    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_parsed = urlparse(base_url)
        self.forms = []
        self.links = []
        self._active_form = None

    def handle_starttag(self, tag: str, attrs):
        tag = tag.lower()
        attr_map = {str(k).lower(): (v or "") for k, v in attrs}
        if tag == "form":
            action = attr_map.get("action") or self.base_url
            method = (attr_map.get("method") or "GET").strip().upper() or "GET"
            full_action = urljoin(self.base_url, action)
            self._active_form = {"url": full_action, "method": method, "fields": []}
        elif tag in ("input", "textarea", "select") and self._active_form is not None:
            name = (attr_map.get("name") or "").strip()
            if name and name not in self._active_form["fields"]:
                self._active_form["fields"].append(name)
        elif tag == "a":
            href = (attr_map.get("href") or "").strip()
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
                full_link = urljoin(self.base_url, href)
                p = urlparse(full_link)
                if p.scheme in ("http", "https") and p.netloc == self.base_parsed.netloc:
                    self.links.append(full_link)

    def handle_endtag(self, tag: str):
        if tag.lower() == "form" and self._active_form is not None:
            self.forms.append(self._active_form)
            self._active_form = None


def _extract_html_forms_and_links(html_text: str, page_url: str) -> tuple[list, list]:
    if not html_text or ("<form" not in html_text.lower() and "<a " not in html_text.lower()):
        return [], []
    extractor = _KatanaHTMLExtractor(page_url)
    try:
        extractor.feed(html_text)
        extractor.close()
    except Exception:
        pass
    if extractor._active_form is not None:
        extractor.forms.append(extractor._active_form)
    return extractor.forms, extractor.links


def _normalize_field_names(raw_fields) -> list:
    out = []
    if not isinstance(raw_fields, list):
        return out
    for item in raw_fields:
        if isinstance(item, dict):
            name = (item.get("name") or item.get("field") or "").strip()
        else:
            name = str(item).strip()
        if name and name not in out:
            out.append(name)
    return out


def run_katana_scan(target_url: str, run_id: str = "", depth: int = 2, extra_targets: list | None = None) -> dict:
    """
    Katana: يزحف على الهدف (والنطاقات الحية الإضافية) ويستخرج الروابط والبارامترات والنماذج (-fx) وملفات JS.
    """
    run_id, run_dir, err = _ensure_run_dir(run_id)
    if err:
        return {"run_id": run_id, "target_url": target_url, "error": err, "status": "failed"}

    results_file = os.path.join(run_dir, "katana.json")

    targets = list(dict.fromkeys(
        [str(target_url).strip()] + [str(u).strip() for u in (extra_targets or []) if u and str(u).strip()]
    ))[:6]

    katana_bin = shutil.which("katana")
    if not katana_bin:
        go_katana = os.path.expanduser("~/go/bin/katana")
        katana_bin = go_katana if os.path.isfile(go_katana) else "katana"

    try:
        if len(targets) == 1:
            target_args = ["-u", targets[0]]
        else:
            targets_file = os.path.join(run_dir, "katana_targets.txt")
            with open(targets_file, "w", encoding="utf-8") as tf:
                for t in targets:
                    tf.write(t + "\n")
            target_args = ["-list", targets_file]

        cmd = [
            katana_bin, *target_args,
            "-j", "-silent",
            "-d", str(depth),
            "-jc", "-fx", "-kf", "all",
            "-rate-limit", "30",
            "-timeout", "10",
            "-ct", "90s" if len(targets) > 1 else "60s",
        ]
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)

        urls = []
        url_map = {}

        def _upsert_endpoint(ep_url: str, method: str = "GET", fields: list | None = None, technologies: list | None = None):
            ep_clean = (ep_url or "").strip()
            if not ep_clean:
                return
            m_clean = (method or "GET").strip().upper() or "GET"
            key = (m_clean, ep_clean)
            f_clean = _normalize_field_names(fields or [])
            t_clean = list(technologies or [])
            if key in url_map:
                existing = url_map[key]
                for fn in f_clean:
                    if fn not in existing["fields"]:
                        existing["fields"].append(fn)
                for tc in t_clean:
                    if tc not in existing["technologies"]:
                        existing["technologies"].append(tc)
            else:
                entry = {
                    "url": ep_clean,
                    "method": m_clean,
                    "technologies": t_clean,
                    "fields": f_clean,
                }
                url_map[key] = entry
                urls.append(entry)

        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                req = data.get("request") or {}
                resp = data.get("response") or {}
                ep = req.get("endpoint", data.get("url", ""))
                method = (req.get("method", "GET") or "GET").upper()
                line_fields = _normalize_field_names(data.get("fields", []))

                # Form submission JSONL lines emitted by -fx may store inputs in request.body
                req_body = req.get("body") or ""
                if req_body and isinstance(req_body, str) and "=" in req_body:
                    for bk in parse_qs(req_body, keep_blank_values=True).keys():
                        if bk not in line_fields:
                            line_fields.append(bk)

                _upsert_endpoint(ep, method=method, fields=line_fields, technologies=data.get("technologies", []))

                # Structured forms list if emitted by Katana -fx
                for frm in (data.get("forms") or []):
                    if not isinstance(frm, dict):
                        continue
                    f_ep = urljoin(ep or target_url, frm.get("action") or ep or target_url)
                    f_method = (frm.get("method") or "POST").strip().upper()
                    f_fields = _normalize_field_names(frm.get("fields") or [])
                    _upsert_endpoint(f_ep, method=f_method, fields=f_fields)

                # Deterministic HTML <form> & parameterized <a href> extraction from response.body
                body = resp.get("body") or ""
                if isinstance(body, str) and body and (ep or target_url):
                    html_forms, html_links = _extract_html_forms_and_links(body, ep or target_url)
                    for hf in html_forms:
                        _upsert_endpoint(hf["url"], method=hf["method"], fields=hf["fields"])
                    for hl in html_links:
                        if "?" in hl:
                            _upsert_endpoint(hl, method="GET", fields=[])
            except json.JSONDecodeError:
                continue

        if result.returncode != 0 and not urls:
            err_msg = (result.stderr or result.stdout or "").strip() or (
                f"Katana exited with code {result.returncode}"
            )
            return {
                "run_id": run_id,
                "target_url": target_url,
                "error": err_msg,
                "status": "failed",
            }

        with open(results_file, "w", encoding="utf-8") as f:
            json.dump(urls, f, indent=2)

        urls_with_params = [u for u in urls if "?" in u.get("url", "")]
        forms = [u for u in urls if u.get("method") == "POST" or u.get("fields")]

        param_names = set()
        js_files = []
        seen_js = set()
        for u in urls:
            raw_u = u.get("url", "")
            parsed_u = urlparse(raw_u)
            for k in parse_qs(parsed_u.query, keep_blank_values=True).keys():
                param_names.add(k)
            for fld in (u.get("fields") or []):
                if isinstance(fld, str) and fld.strip():
                    param_names.add(fld.strip())
            if parsed_u.path.lower().endswith(".js") and raw_u not in seen_js:
                seen_js.add(raw_u)
                js_files.append(raw_u)

        summary = {
            "run_id": run_id,
            "target_url": target_url,
            "targets_scanned": targets,
            "total_urls": len(urls),
            "urls_with_params": len(urls_with_params),
            "forms_count": len(forms),
            "forms": forms[:25],
            "unique_param_names": sorted(param_names),
            "js_files_count": len(js_files),
            "js_files": js_files[:20],
            "sample_urls": urls[:40],
            "sample_params": urls_with_params[:30],
            "full_data_path": results_file,
            "status": "success",
        }
        if not urls and result.stderr.strip():
            summary["stderr"] = result.stderr.strip()
        return summary

    except subprocess.TimeoutExpired:
        return {"run_id": run_id, "target_url": target_url, "error": "Katana timed out", "status": "timeout"}
    except FileNotFoundError:
        return {"run_id": run_id, "target_url": target_url, "error": "Katana not installed", "status": "not_installed"}
    except Exception as e:
        return {"run_id": run_id, "target_url": target_url, "error": str(e), "status": "failed"}


def _parse_dirsearch_output(raw_text: str, target_url: str) -> list:
    """يحلل مخرجات dirsearch سواء كانت JSON أو نص عادي (plain text)."""
    paths = []
    text = (raw_text or "").strip()
    if not text:
        return paths

    # 1) Try JSON first
    try:
        data = json.loads(text)
        raw_results = data.get("results", []) if isinstance(data, dict) else data
        if isinstance(raw_results, dict):
            entries = []
            for v in raw_results.values():
                if isinstance(v, list):
                    entries.extend(v)
        elif isinstance(raw_results, list):
            entries = raw_results
        else:
            entries = []

        for r in entries:
            if not isinstance(r, dict):
                continue
            full_u = r.get("url", "")
            p = r.get("path") or (urlparse(full_u).path if full_u else "")
            raw_sz = r.get("size")
            if raw_sz is None:
                raw_sz = r.get("content-length")
            if raw_sz is None:
                raw_sz = r.get("content_length")
            paths.append({
                "path": p,
                "url": full_u or (target_url.rstrip("/") + "/" + p.lstrip("/")),
                "status": int(r.get("status", 0) or 0),
                "size": raw_sz,
                "redirect": r.get("redirect", ""),
            })
        return paths
    except Exception:
        pass

    # 2) Fallback: parse dirsearch plain-text output ("200   101B   http://..." or "[00:45:41] 200 -  101B  - http://...")
    seen = set()
    for line in text.splitlines():
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        if not clean or clean.startswith("#"):
            continue
        m = re.match(
            r"^(?:\[\d{2}:\d{2}:\d{2}\]\s+)?(\d{3})\s*(?:-\s*)?(\S+)\s*(?:-\s*)?(https?://\S+)(?:\s*->\s*(\S+))?",
            clean,
        )
        if m:
            st = int(m.group(1))
            sz = m.group(2)
            full_u = m.group(3).strip()
            redir = (m.group(4) or "").strip()
            p = urlparse(full_u).path or "/"
            if (st, full_u) not in seen:
                seen.add((st, full_u))
                paths.append({
                    "path": p,
                    "url": full_u,
                    "status": st,
                    "size": sz,
                    "redirect": redir,
                })
    return paths


_DIRSEARCH_EXT_RE = re.compile(
    r"\.(?:xlsx|xls|csv|pdf|docx|doc|sql|sqlite|db|db3|bak|backp|bkp|old|temp|tmp|"
    r"zip|tar|tar\.gz|tar\.bz2|gz|7z|rar|env|log|json|xml|yml|yaml|config|conf|ini|cfg|"
    r"key|pem|ppk|ovpn|rdp|p12|pfx|crt|cer|jks|keystore|properties|aws|secret|token|oauth|swp)$",
    re.I,
)
_DIRSEARCH_KW_RE = re.compile(
    r"(?<![a-z0-9])(?:\.git|\.env|backup|dump|export|database|db_backup|db_dump|"
    r"confidential|internal|private|secret|admin|administrator|users|employee|employees|"
    r"payroll|hr|finance|financial|credential|credentials|password|passwd|pwd|token|"
    r"api_key|apikey|access_key|secret_key|aws_key|s3_key|identity|ssn|social_security|"
    r"dob|date_of_birth|address|phone|mobile|email|salary|bank|account|cvv|expiry|"
    r"phpinfo|swagger|config|login|upload)(?![a-z0-9])",
    re.I,
)
_DIRSEARCH_PII_PATH_RE = re.compile(
    r"(?:/api/v\d+/(?:users|customers|employees|accounts|orders|invoices)|"
    r"/api/(?:user|users|customer|customers|employee|employees|admin)|"
    r"/export/|/backup/|/dump/|/download/|/files/|/uploads/|/documents/|"
    r"/reports/|/statements/|/invoices/|/receipts/|/payroll/)",
    re.I,
)


def _parse_size_bytes(size_val) -> int:
    """Normalizes dirsearch size values (int, '101B', '2KB', etc.) to approximate byte int."""
    if isinstance(size_val, (int, float)):
        return int(size_val)
    s = str(size_val or "").strip().upper()
    if not s:
        return 0
    m = re.match(r"^(\d+(?:\.\d+)?)\s*(B|KB|K|MB|M|GB|G)?$", s)
    if not m:
        return 0
    num = float(m.group(1))
    unit = m.group(2) or "B"
    mult = {"B": 1, "K": 1024, "KB": 1024, "M": 1048576, "MB": 1048576, "G": 1073741824, "GB": 1073741824}.get(unit, 1)
    return int(num * mult)


def _filter_waf_dirsearch_noise(all_paths: list) -> tuple[list, int]:
    """
    Filters dirsearch false positives:
    - Blanket WAF / Cloudflare 403 blocks (size==0 or >=3 identical-size 403s per host).
    - Soft-404 error redirects (301/302/307 redirecting to error.aspx / /error / 404).
    - Case-insensitive duplicate paths on the same host & status (e.g. /ADMIN.php, /Admin.php, /admin.php).
    """
    host_403_counts: Counter = Counter()
    for p in all_paths:
        if p.get("status") == 403:
            host = (urlparse(p.get("url", "")).hostname or "").lower()
            sz = _parse_size_bytes(p.get("size", 0))
            host_403_counts[(host, sz)] += 1

    clean_paths = []
    seen_case_insensitive = set()
    waf_blocked = 0
    for p in all_paths:
        st = p.get("status", 0)
        full_u = p.get("url", "")
        host = (urlparse(full_u).hostname or "").lower()
        redir = (p.get("redirect") or "").lower()

        if st == 403:
            raw_sz = p.get("size")
            if raw_sz is not None:
                sz = _parse_size_bytes(raw_sz)
                if sz == 0 or host_403_counts[(host, sz)] >= 3:
                    waf_blocked += 1
                    continue

        if st in (301, 302, 303, 307, 308) and redir:
            if any(tok in redir for tok in ("/error", "error.aspx", "err=0", "/404", "notfound", "not-found")):
                waf_blocked += 1
                continue

        norm_path = (p.get("path") or urlparse(full_u).path or "").lower().rstrip("/") or "/"
        dedup_key = (host, norm_path, st)
        if dedup_key in seen_case_insensitive:
            continue
        seen_case_insensitive.add(dedup_key)
        clean_paths.append(p)
    return clean_paths, waf_blocked


def _select_dirsearch_extensions(run_dir: str) -> str:
    """Chooses high-signal extensions based on WhatWeb technologies (always preserving DB/key/config checks)."""
    base_exts = [
        "bak", "old", "zip", "tar.gz", "sql", "sqlite", "db", "env",
        "json", "yml", "yaml", "conf", "config", "ini", "log", "xml",
        "key", "pem", "properties", "swp", "bkp", "txt", "html",
    ]
    tech_str = ""
    ww_path = os.path.join(run_dir, "whatweb.json")
    if os.path.exists(ww_path):
        try:
            with open(ww_path, "r", encoding="utf-8", errors="replace") as f:
                ww_data = json.load(f)
            names = [
                str(t.get("name", "")) for t in (ww_data.get("web_technologies") or []) if isinstance(t, dict)
            ] + [str(fp) for fp in (ww_data.get("web_fingerprints") or [])]
            tech_str = " ".join(names).lower()
        except Exception:
            tech_str = ""

    if any(k in tech_str for k in ("asp.net", "iis", "microsoft")):
        stack_exts = ["aspx", "asp", "ashx", "asmx", "svc"]
    elif any(k in tech_str for k in ("php", "wordpress", "apache", "laravel")):
        stack_exts = ["php", "inc"]
    elif any(k in tech_str for k in ("express", "node", "angular", "react", "next")):
        stack_exts = ["js", "map"]
    else:
        stack_exts = ["php", "aspx", "asp", "jsp"]

    return ",".join(dict.fromkeys(stack_exts + base_exts))


def run_dirsearch_scan(target_url: str, run_id: str = "", extra_targets: list | None = None) -> dict:
    """
    dirsearch: يكتشف المسارات المخفية والملفات الحساسة (.git, .env, .sql, .bak, admin, PII paths).
    يدعم فحص الهدف الأساسي + أي Virtual Hosts إضافية اختارها Decision Maker مع فلترة حجب الـ WAF (403).
    """
    run_id, run_dir, err = _ensure_run_dir(run_id)
    if err:
        return {"run_id": run_id, "target_url": target_url, "error": err, "status": "failed"}

    results_file = os.path.join(run_dir, "dirsearch.json")
    dirsearch_bin = shutil.which("dirsearch") or "dirsearch"
    ext_arg = _select_dirsearch_extensions(run_dir)

    targets = list(dict.fromkeys(
        [str(target_url).strip()] + [str(u).strip() for u in (extra_targets or []) if u and str(u).strip()]
    ))[:5]

    try:
        all_paths = []
        seen_url_status = set()
        any_succeeded = False
        last_err = ""

        for idx, tgt in enumerate(targets):
            out_file = results_file if len(targets) == 1 else os.path.join(run_dir, f"dirsearch_{idx}.json")
            max_sec = "90" if idx == 0 else "45"
            cmd = [
                dirsearch_bin, "-u", tgt,
                "-e", ext_arg,
                "-t", "20",
                "--max-time", max_sec,
                "--exclude-status", "400,404,429,500,502,503",
                "--random-agent",
                "-O", "json",
                "-o", out_file,
                "--quiet",
            ]
            sub_timeout = 180 if idx == 0 else 90
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=sub_timeout)

            tgt_paths = []
            if os.path.exists(out_file):
                try:
                    with open(out_file, "r", encoding="utf-8", errors="replace") as f:
                        tgt_paths = _parse_dirsearch_output(f.read(), tgt)
                except Exception:
                    tgt_paths = []
            if not tgt_paths and result.stdout:
                tgt_paths = _parse_dirsearch_output(result.stdout, tgt)

            if result.returncode == 0 or tgt_paths:
                any_succeeded = True
            else:
                last_err = (result.stderr or result.stdout or "").strip() or (
                    f"dirsearch exited with code {result.returncode}"
                )

            for item in tgt_paths:
                key = (item.get("url", ""), item.get("status", 0))
                if key not in seen_url_status:
                    seen_url_status.add(key)
                    all_paths.append(item)

        if not any_succeeded and not all_paths:
            return {
                "run_id": run_id,
                "target_url": target_url,
                "error": last_err or "dirsearch failed",
                "status": "failed",
            }

        clean_paths, waf_blocked_count = _filter_waf_dirsearch_noise(all_paths)

        # Persist noise-filtered normalized JSON list for get_artifact/recon_merge
        with open(results_file, "w", encoding="utf-8") as f:
            json.dump(clean_paths, f, indent=2)

        interesting = [p for p in clean_paths if p.get("status") in [200, 201, 204, 206, 301, 302, 307, 401, 403]]
        sensitive_paths = []
        for p in interesting:
            path_part = urlparse(p.get("url", "") or p.get("path", "")).path or p.get("path", "")
            full_str = f"{p.get('path', '')} {p.get('url', '')}"
            if (
                _DIRSEARCH_EXT_RE.search(path_part)
                or _DIRSEARCH_KW_RE.search(full_str)
                or _DIRSEARCH_PII_PATH_RE.search(full_str)
            ):
                sensitive_paths.append(p)

        return {
            "run_id": run_id,
            "target_url": target_url,
            "targets_scanned": targets,
            "total_paths": len(clean_paths),
            "waf_blocked_403_filtered": waf_blocked_count,
            "interesting_count": len(interesting),
            "interesting_paths": interesting[:40],
            "sensitive_paths": sensitive_paths[:30],
            "full_data_path": results_file,
            "status": "success",
        }

    except subprocess.TimeoutExpired:
        return {"run_id": run_id, "target_url": target_url, "error": "dirsearch timed out", "status": "timeout"}
    except FileNotFoundError:
        return {"run_id": run_id, "target_url": target_url, "error": "dirsearch not installed", "status": "not_installed"}
    except Exception as e:
        return {"run_id": run_id, "target_url": target_url, "error": str(e), "status": "failed"}


def _build_secretfinder_cmd(target: str, extract_links: bool = True) -> list:
    candidates = [
        os.path.expanduser("~/SecretFinder/SecretFinder.py"),
        "/opt/SecretFinder/SecretFinder.py",
        os.path.expanduser("~/tools/SecretFinder/SecretFinder.py"),
    ]
    sf_bin = shutil.which("secretfinder")
    if sf_bin:
        real_bin = os.path.realpath(sf_bin)
        if real_bin.endswith(".py"):
            candidates.insert(0, real_bin)

    script = next((c for c in candidates if os.path.isfile(c)), None)
    if script:
        import importlib.util
        sf_dir = os.path.dirname(script)
        if importlib.util.find_spec("jsbeautifier") is not None:
            py_exec = sys.executable
        else:
            py_exec = next(
                (p for p in (
                    os.path.join(sf_dir, "venv", "bin", "python"),
                    os.path.join(sf_dir, ".venv", "bin", "python"),
                    os.path.join(sf_dir, "env", "bin", "python"),
                ) if os.path.isfile(p)),
                sys.executable,
            )
        cmd = [py_exec, script, "-i", target]
    elif sf_bin:
        cmd = [sf_bin, "-i", target]
    else:
        cmd = ["secretfinder", "-i", target]

    if extract_links:
        cmd.append("-e")
    cmd.extend(["-o", "cli"])
    return cmd


def _parse_secretfinder_stdout(stdout: str, default_file: str) -> list:
    secrets = []
    current_file = default_file
    for line in (stdout or "").splitlines():
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        if not clean:
            continue
        url_m = re.match(r"^\[\s*\+\s*\]\s*URL:\s*(.+)", clean, re.I)
        if url_m:
            current_file = url_m.group(1).strip()
        elif "->" in clean and not clean.startswith("["):
            parts = clean.split("->", 1)
            stype = parts[0].strip()
            sval = parts[1].strip()
            if stype and sval:
                secrets.append({
                    "type": stype,
                    "value": sval,
                    "file": current_file,
                    "line": 0,
                })
    return secrets


_VENDOR_JS_RE = re.compile(
    r"(?:/|^)(?:jquery(?:[-.\d]*)|bootstrap(?:[-.\d]*)|moment(?:[-.\d]*)|popper|lodash|underscore|"
    r"gtm|analytics|gtag|recaptcha|fontawesome|slick|owl\.carousel|modernizr|"
    r"polyfills?(?:-[a-z0-9]+)?|zone(?:[-.\da-z]*)|webpack(?:-[a-z0-9]+)?)(?:\.min)?\.js(?:$|\?)",
    re.I,
)


def _is_vendor_js_url(url: str) -> bool:
    return bool(_VENDOR_JS_RE.search(urlparse(url or "").path or (url or "")))


def _looks_like_svg_or_html_b64(val: str) -> bool:
    """Detects Base64-encoded SVG paths/XML/CSS mistakenly flagged as API SIDs."""
    s = (val or "").strip()
    if len(s) < 12:
        return False
    try:
        padded = s + "=" * (-len(s) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore").lower()
        return any(tok in decoded for tok in ("<svg", "fill=", "xmlns", "<path", "<div", "width=", "height="))
    except Exception:
        return False


def _is_valid_secret_finding(sec: dict) -> bool:
    """
    Filters common SecretFinder regex false positives while preserving real secrets & lab keys:
    - Drops public google_captcha site keys
    - Validates Twilio Account/App SID exact hex formats (AC/AP + 32 hex chars)
    - Drops third-party vendor libs like moment.min.js
    - Drops CSS/icon route blobs in possible_Creds and generic English phrases in authorization_api
    """
    stype = (sec.get("type") or "").strip().lower()
    sval = (sec.get("value") or "").strip()
    sfile = (sec.get("file") or "").strip()

    if not sval or _is_vendor_js_url(sfile):
        return False

    if stype == "google_captcha":
        return False

    if stype in ("twilio_account_sid", "twilio_app_sid"):
        expected_prefix = "AC" if stype == "twilio_account_sid" else "AP"
        return bool(re.fullmatch(rf"{expected_prefix}[0-9a-fA-F]{{32}}", sval))

    if stype == "heroku api key":
        # SecretFinder matches any standard UUID as Heroku API Key (e.g. Azure Tenant IDs in SPA bundles)
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", sval):
            if "heroku" not in (sval + " " + sfile).lower():
                return False

    if stype == "authorization_basic":
        # Reject X.509 JS identifiers like basicConstraints / BasicOCSPResponse
        if not re.match(r"^(?:authorization\s*[:=]\s*)?basic\s+[A-Za-z0-9+/=_:-]{8,}$", sval, re.I):
            return False

    if _looks_like_svg_or_html_b64(sval):
        return False

    if stype == "possible_creds":
        low = sval.lower()
        if any(ext in low for ext in (".css", ".svg", ".png", ".jpg", ".woff", "stylesheets/")):
            return False
        if any(js_tok in sval for js_tok in ("function(", "return ", "prototype", ".password", ".getPassword", ".host=", ".port=")):
            return False
        if "caseDeflectionEnabled" in sval or "designedviewer" in low:
            return False
        # Require an actual key=value or key: value with non-trivial secret length
        m = re.search(r"(?:password|passwd|pwd|secret|token|apikey|api_key|pass)\s*[:=]\s*['\"]?([^\s'\";,]{6,})", sval, re.I)
        if not m:
            return False
        cand = m.group(1).strip()
        if cand.lower() in ("password", "enter", "required", "true", "false", "null", "undefined", "string") or cand.startswith(("r.", "n.", "e.", "t.", "this.")):
            return False

    if stype == "authorization_api":
        low = sval.lower()
        # Reject generic English doc phrases like "API specifications" or "api regex"
        if re.fullmatch(r"[a-zA-Z\s]{3,40}", sval) and not any(ch.isdigit() for ch in sval) and "_" not in sval:
            return False
        if low in ("api regex", "api specifications", "api specification", "api key", "api token"):
            return False

    return True


_JS_REF_IN_TEXT_RE = re.compile(
    r"""["']((?:https?://[^"'\\\s<>]+?|/[A-Za-z0-9_./%\-]+)\.js(?:\?[^"'\\\s<>]*)?)["']""",
    re.I,
)
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
_SITEMAP_LOC_RE = re.compile(r"""<loc>\s*([^<]+?)\s*</loc>""", re.I)
_STATIC_SKIP_EXT_RE = re.compile(
    r"\.(?:zip|tar|gz|bz2|7z|rar|sql|sqlite|db|bak|bkp|old|env|git|json|xml|txt|csv|xlsx|pdf|png|jpg|jpeg|svg|css|woff2?|ico)$",
    re.I,
)


def _safe_http_get_text(url: str, timeout: float = 3.0, max_bytes: int = 262144) -> str:
    import urllib.request
    from safety_guard import is_target_allowed

    origin_host = (urlparse(url).hostname or "").lower()
    is_target_allowed(url)

    class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redir_host = (urlparse(newurl).hostname or "").lower()
            if redir_host != origin_host:
                raise PermissionError(f"Blocked cross-host redirect to {newurl}")
            is_target_allowed(newurl)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(_ScopedRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "VEXORA-Recon/2.0"})
    with opener.open(req, timeout=timeout) as resp:
        return resp.read(max_bytes).decode("utf-8", errors="replace")


def discover_deep_js_urls(
    target_url: str,
    base_js_urls: list[str] | None = None,
    extra_pages: list[str] | None = None,
    max_extra: int = 15,
    fetcher=None,
) -> list[str]:
    """
    Hard-tier JS discovery chainer:
    1) Checks /sitemap.xml for .js URLs and HTML app entry routes (e.g., /staging).
    2) Inspects discovered HTML pages (e.g., dirsearch 200 hits like /staging) for <script src="...">.
    3) Inspects first-party JS bundles (e.g., /static/app.js) for dynamically referenced chunk paths
       such as '/static/chunks/internal-admin-7f3a.js'.
    Strictly restricted to the same hostname as target_url and filters vendor libraries.
    """
    base_url = (target_url or "").strip()
    if not base_url:
        return []
    base_host = (urlparse(base_url).hostname or "").lower()
    if not base_host:
        return []

    fetch = fetcher or _safe_http_get_text
    existing = {str(u).strip() for u in (base_js_urls or []) if u and str(u).strip()}
    discovered: list[str] = []
    seen: set[str] = set(existing)

    def _same_host_js(raw: str, origin: str) -> str:
        full = urljoin(origin, raw.strip())
        pu = urlparse(full)
        if pu.scheme not in ("http", "https"):
            return ""
        if (pu.hostname or "").lower() != base_host:
            return ""
        if not pu.path.lower().endswith(".js"):
            return ""
        if _is_vendor_js_url(full):
            return ""
        return full

    def _record_js(full: str) -> None:
        if full and full not in seen and len(discovered) < max_extra:
            seen.add(full)
            discovered.append(full)

    pages_to_scan: list[str] = []
    seen_pages: set[str] = set()

    def _queue_page(raw_page: str) -> None:
        p = urljoin(base_url, str(raw_page or "").strip())
        pu = urlparse(p)
        if pu.scheme in ("http", "https") and (pu.hostname or "").lower() == base_host:
            if not _STATIC_SKIP_EXT_RE.search(pu.path) and not pu.path.lower().endswith(".js"):
                if p not in seen_pages and len(pages_to_scan) < 6:
                    seen_pages.add(p)
                    pages_to_scan.append(p)

    for ep in (extra_pages or []):
        _queue_page(ep)

    # 1) Check /sitemap.xml
    try:
        sm_url = urljoin(base_url.rstrip("/") + "/", "sitemap.xml")
        sm_body = fetch(sm_url)
        for loc in _SITEMAP_LOC_RE.findall(sm_body or ""):
            if loc.lower().split("?")[0].endswith(".js"):
                _record_js(_same_host_js(loc, base_url))
            elif any(seg in loc.lower() for seg in ("/staging", "/portal", "/admin", "/dev", "/app", "/dashboard")):
                _queue_page(loc)
    except Exception:
        pass

    # 2) Scan HTML entry pages (e.g., /staging discovered by dirsearch or sitemap)
    for page_url in pages_to_scan:
        try:
            body = fetch(page_url)
            for src in _SCRIPT_SRC_RE.findall(body or ""):
                _record_js(_same_host_js(src, page_url))
        except Exception:
            continue

    # 3) Scan first-party JS bundles for nested chunk references
    app_js = [u for u in dict.fromkeys(base_js_urls or []) if u and not _is_vendor_js_url(u)]
    for js_url in app_js[:8]:
        try:
            body = fetch(js_url)
            for ref in _JS_REF_IN_TEXT_RE.findall(body or ""):
                _record_js(_same_host_js(ref, js_url))
        except Exception:
            continue

    return discovered


def _mask_secret_value(val: str) -> str:
    """Masks discovered secret values (first 4 ... last 4) so raw credentials are not stored on disk."""
    s = (val or "").strip()
    if len(s) <= 8:
        return "***"
    if len(s) <= 12:
        return s[:2] + "..." + s[-2:]
    return s[:4] + "..." + s[-4:]


def run_secretfinder_scan(
    target_url: str,
    run_id: str = "",
    extra_js_urls: list = None,
    extra_targets: list | None = None,
) -> dict:
    """
    SecretFinder: يحلل ملفات JS ويطلع الأسرار والمفاتيح والتوكنز.
    المدخل: نطاق شغال + بورتالات أولوية اختيارية + روابط JS إضافية اختيارية (من Katana).
    المخرج: Smart Summary نظيف بعد فلترة الـ False Positives + حفظ القائمة في secrets.json.
    """
    run_id, run_dir, err = _ensure_run_dir(run_id)
    if err:
        return {"run_id": run_id, "target_url": target_url, "error": err, "status": "failed"}

    results_file = os.path.join(run_dir, "secrets.json")

    scan_targets = list(dict.fromkeys(
        [str(target_url).strip()] + [str(u).strip() for u in (extra_targets or []) if u and str(u).strip()]
    ))[:5]

    try:
        secrets = []
        any_succeeded = False
        last_err = ""
        last_stderr = ""
        deadline = time.monotonic() + 480  # Stay safely inside Windows 660s SSE read timeout

        for idx, tgt in enumerate(scan_targets):
            remaining = deadline - time.monotonic()
            if remaining <= 10:
                break
            per_timeout = int(min(150 if idx == 0 else 90, remaining))
            cmd = _build_secretfinder_cmd(tgt, extract_links=True)
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=per_timeout)
            parsed_hits = _parse_secretfinder_stdout(result.stdout, tgt)
            if result.returncode == 0 or parsed_hits:
                any_succeeded = True
            else:
                last_err = (result.stderr or result.stdout or "").strip() or (
                    f"SecretFinder exited with code {result.returncode}"
                )
            if result.stderr:
                last_stderr = result.stderr.strip()
            secrets.extend(parsed_hits)

        if not any_succeeded and not secrets:
            return {
                "run_id": run_id,
                "target_url": target_url,
                "error": last_err or "SecretFinder failed",
                "status": "failed",
            }

        # فحص ملفات JS التطبيقية اللي Katana + deep discovery جابوها (مع استبعاد مكتبات الطرف التالت)
        if extra_js_urls:
            app_js = [u for u in dict.fromkeys(extra_js_urls) if u and not _is_vendor_js_url(u)]
            for js_u in app_js[:25]:
                remaining = deadline - time.monotonic()
                if remaining <= 5:
                    break
                try:
                    sub_cmd = _build_secretfinder_cmd(js_u, extract_links=False)
                    sub_res = subprocess.run(sub_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=int(min(30, remaining)))
                    secrets.extend(_parse_secretfinder_stdout(sub_res.stdout, js_u))
                except Exception:
                    continue

        # إزالة التكرار + فلترة الـ False Positives + إخفاء القيمة الحقيقية
        deduped = []
        seen = set()
        filtered_noise_count = 0
        for s in secrets:
            key = (s["type"], s["value"], s["file"])
            if key in seen:
                continue
            seen.add(key)
            if not _is_valid_secret_finding(s):
                filtered_noise_count += 1
                continue
            deduped.append({
                **s,
                "value": _mask_secret_value(s["value"]),
            })

        with open(results_file, "w", encoding="utf-8") as f:
            json.dump(deduped, f, indent=2)

        type_counts = Counter(s["type"] for s in deduped)
        summary = {
            "run_id": run_id,
            "target_url": target_url,
            "targets_scanned": scan_targets,
            "secrets_count": len(deduped),
            "filtered_noise_count": filtered_noise_count,
            "secret_types": dict(type_counts),
            "secrets": deduped[:15],
            "full_data_path": results_file,
            "status": "success",
        }
        if not deduped and last_stderr:
            summary["stderr"] = last_stderr
        return summary

    except subprocess.TimeoutExpired:
        return {"run_id": run_id, "target_url": target_url, "error": "SecretFinder timed out", "status": "timeout"}
    except FileNotFoundError:
        return {"run_id": run_id, "target_url": target_url, "error": "SecretFinder not installed", "status": "not_installed"}
    except Exception as e:
        return {"run_id": run_id, "target_url": target_url, "error": str(e), "status": "failed"}
