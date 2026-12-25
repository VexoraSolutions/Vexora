"""
server.py — FastMCP على Kali
"""
import json
import os
from fastmcp import FastMCP
from safety_guard import is_target_allowed, is_passive_target_allowed, filter_allowed_targets
from parsers import (
    RUNS_BASE, validate_run_id,
    run_nmap_scan, run_whatweb_scan, run_nuclei_scan,
    run_subfinder_scan, read_subdomain_batch,
    run_httpx_scan, run_katana_scan, run_dirsearch_scan, run_secretfinder_scan,
    discover_deep_js_urls,
    persist_artifact, read_artifact,
)

mcp = FastMCP("Security Tools MCP Server")


def _ensure_status(result: dict) -> dict:
    """بيضمن وجود status حتى لو دالة الفحص القديمة مرجّعتهوش."""
    if "status" not in result:
        if "error" in result:
            e = str(result["error"]).lower()
            result["status"] = ("timeout" if "timed out" in e
                                else "not_installed" if "not installed" in e
                                else "failed")
        else:
            result["status"] = "success"
    return result


def _validate_optional_run_id(run_id: str) -> str | None:
    if run_id and not validate_run_id(run_id):
        return json.dumps({"status": "failed", "error": f"Invalid run_id: {run_id!r}"}, indent=2)
    return None


@mcp.tool()
def get_service_inventory(target: str, run_id: str = "") -> str:
    """Authorized Nmap scan + persist to run folder."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    is_target_allowed(target)
    result = _ensure_status(run_nmap_scan(target))
    rid, path, err = persist_artifact(run_id, "nmap.json", result)
    result["run_id"] = rid
    result["artifact_path"] = path
    if err:
        result["artifact_save_error"] = err
    return json.dumps(result, indent=2)


@mcp.tool()
def get_web_technologies(target: str, run_id: str = "") -> str:
    """WhatWeb + persist to run folder."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    is_target_allowed(target)
    result = _ensure_status(run_whatweb_scan(target))
    rid, path, err = persist_artifact(run_id, "whatweb.json", result)
    result["run_id"] = rid
    result["artifact_path"] = path
    if err:
        result["artifact_save_error"] = err
    return json.dumps(result, indent=2)


@mcp.tool()
def verify_finding_safely(target: str, template: str = "", run_id: str = "") -> str:
    """Nuclei (safe templates) + persist."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    is_target_allowed(target)
    result = _ensure_status(run_nuclei_scan(target, template=template))
    rid, path, err = persist_artifact(run_id, "nuclei.json", result)
    result["run_id"] = rid
    result["artifact_path"] = path
    if err:
        result["artifact_save_error"] = err
    return json.dumps(result, indent=2)


@mcp.tool()
def get_subdomains(target: str, run_id: str = "") -> str:
    """Subfinder (passive). Saves full list + small summary dict."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    is_passive_target_allowed(target)
    result = _ensure_status(run_subfinder_scan(target, run_id=run_id))
    if result.get("status") == "success":
        rid, path, err = persist_artifact(
            result.get("run_id", run_id), "subfinder_summary.json", result
        )
        result["summary_path"] = path
        if err:
            result["summary_save_error"] = err
    return json.dumps(result, indent=2)


@mcp.tool()
def get_subdomain_batch(path: str, offset: int = 0, limit: int = 50) -> str:
    """Fetch a batch from a saved subdomain list file."""
    return json.dumps(read_subdomain_batch(path, offset=offset, limit=limit), indent=2)


@mcp.tool()
def get_artifact(path: str) -> str:
    """CODE-SIDE: read any saved JSON artifact (dict or list)."""
    return json.dumps(read_artifact(path), indent=2)


@mcp.tool()
def check_urls_liveness(
    targets: list[str] | None = None,
    run_id: str = "",
    from_subfinder: bool = False,
    max_targets: int = 50,
) -> str:
    """httpx: probe which subdomains/URLs are alive and persist httpx_summary.json."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    target_list = list(targets or [])
    if not target_list and from_subfinder and run_id:
        sens_path = os.path.join(RUNS_BASE, run_id, "subfinder_sensitive.json")
        if os.path.exists(sens_path):
            try:
                with open(sens_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, list):
                    target_list = loaded
            except Exception:
                pass

    allowed, blocked = filter_allowed_targets(target_list)
    if not allowed:
        return json.dumps({
            "status": "failed",
            "error": "No valid targets provided or all targets blocked by safety guard.",
            "blocked_count": len(blocked),
        }, indent=2)

    result = _ensure_status(run_httpx_scan(allowed, run_id=run_id, max_targets=max_targets))
    if blocked:
        result["blocked_out_of_scope"] = blocked[:10]
        result["blocked_count"] = len(blocked)
    rid, path, err = persist_artifact(result.get("run_id", run_id), "httpx_summary.json", result)
    result["run_id"] = rid
    result["artifact_path"] = path
    if err:
        result["artifact_save_error"] = err
    return json.dumps(result, indent=2)


@mcp.tool()
def crawl_target_urls(
    target_url: str,
    run_id: str = "",
    depth: int = 2,
    extra_targets: list[str] | None = None,
) -> str:
    """Katana: crawl live URL (plus optional extra priority URLs) to extract endpoints, parameters, forms (-fx), and JS files."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    is_target_allowed(target_url)
    allowed_extra, blocked_extra = (
        filter_allowed_targets(extra_targets, raise_if_all_blocked=False)
        if extra_targets else ([], [])
    )
    result = _ensure_status(
        run_katana_scan(target_url, run_id=run_id, depth=depth, extra_targets=allowed_extra)
    )
    if blocked_extra:
        result["blocked_extra_targets"] = blocked_extra[:10]
    rid, path, err = persist_artifact(
        result.get("run_id", run_id), "katana_summary.json", result
    )
    result["run_id"] = rid
    result["artifact_path"] = path
    if err:
        result["artifact_save_error"] = err
    return json.dumps(result, indent=2)


@mcp.tool()
def discover_hidden_paths(
    target_url: str,
    run_id: str = "",
    extra_targets: list[str] | None = None,
) -> str:
    """dirsearch: discover hidden directories and sensitive files (.git, .env, admin) across target and priority URLs."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    is_target_allowed(target_url)
    allowed_extra, blocked_extra = (
        filter_allowed_targets(extra_targets, raise_if_all_blocked=False)
        if extra_targets else ([], [])
    )
    result = _ensure_status(run_dirsearch_scan(target_url, run_id=run_id, extra_targets=allowed_extra))
    if blocked_extra:
        result["blocked_extra_targets"] = blocked_extra[:10]
    rid, path, err = persist_artifact(
        result.get("run_id", run_id), "dirsearch_summary.json", result
    )
    result["run_id"] = rid
    result["artifact_path"] = path
    if err:
        result["artifact_save_error"] = err
    return json.dumps(result, indent=2)


@mcp.tool()
def find_js_secrets(
    target_url: str,
    run_id: str = "",
    extra_js_urls: list[str] | None = None,
    extra_targets: list[str] | None = None,
) -> str:
    """SecretFinder: analyze JavaScript files across target and priority URLs for exposed API keys, tokens, and secrets."""
    err = _validate_optional_run_id(run_id)
    if err:
        return err
    is_target_allowed(target_url)
    allowed_extra, blocked_extra = (
        filter_allowed_targets(extra_targets, raise_if_all_blocked=False)
        if extra_targets else ([], [])
    )
    js_candidates = list(extra_js_urls or [])
    dir_pages = []
    if run_id:
        if not js_candidates:
            kat_sum = os.path.join(RUNS_BASE, run_id, "katana_summary.json")
            if os.path.exists(kat_sum):
                try:
                    with open(kat_sum, "r", encoding="utf-8") as f:
                        kdata = json.load(f)
                    js_candidates = kdata.get("js_files", [])
                except Exception:
                    pass
        dir_json = os.path.join(RUNS_BASE, run_id, "dirsearch.json")
        if os.path.exists(dir_json):
            try:
                with open(dir_json, "r", encoding="utf-8") as f:
                    ddata = json.load(f)
                if isinstance(ddata, list):
                    from urllib.parse import urlparse as _up
                    dir_pages = [
                        it.get("url", "") for it in ddata
                        if isinstance(it, dict)
                        and it.get("status") == 200
                        and it.get("url")
                        and not any(seg.startswith(".") for seg in _up(it.get("url", "")).path.split("/") if seg)
                    ]
            except Exception:
                pass

    deep_js = discover_deep_js_urls(
        target_url, base_js_urls=js_candidates, extra_pages=dir_pages, max_extra=15
    )
    if deep_js:
        js_candidates = list(dict.fromkeys(js_candidates + deep_js))

    allowed_js, _ = (
        filter_allowed_targets(js_candidates, raise_if_all_blocked=False)
        if js_candidates else ([], [])
    )
    result = _ensure_status(run_secretfinder_scan(
        target_url, run_id=run_id, extra_js_urls=allowed_js, extra_targets=allowed_extra
    ))
    if deep_js:
        result["deep_js_discovered"] = deep_js
    if blocked_extra:
        result["blocked_extra_targets"] = blocked_extra[:10]
    rid, path, err = persist_artifact(
        result.get("run_id", run_id), "secrets_summary.json", result
    )
    result["run_id"] = rid
    result["artifact_path"] = path
    if err:
        result["artifact_save_error"] = err
    return json.dumps(result, indent=2)


if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0", port=8000)
