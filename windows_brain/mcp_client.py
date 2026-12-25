"""
mcp_client.py
=============
ده "السنترال" الموحد للمشروع:
- الاتصال بسيرفر Kali عبر MCP (SSE)
- تجهيز الـ LLM المحلي (Ollama)
كل الـ Agents تستورد من هنا بدل ما تكرر الكود.
"""

import os
import json
import asyncio
from mcp.client.sse import sse_client
from mcp.client.session import ClientSession
from crewai import LLM
from safety_guard import is_target_allowed, is_passive_target_allowed, filter_allowed_targets

# =========================================================
# الإعدادات المركزية (Central Config)
# =========================================================
# إعدادات الاتصال بـ Kali (لو حطيت متغير بيئة KALI_IP هيستخدمه)
KALI_IP = os.getenv("KALI_IP", "192.168.1.2")
MCP_SERVER_URL = f"http://{KALI_IP}:8000/sse"

# إعدادات الموديل المحلي Ollama (لو حطيت متغير بيئة هيستخدمه)
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "ollama/qwen2.5")


# =========================================================
# دالة الاتصال الموحدة (Unified Bridge Function)
# =========================================================
def _enforce_windows_pre_rpc_scope(tool_name: str, args: dict) -> tuple[dict, str | None]:
    """Dual-layer scope guard on Windows before sending any RPC to Kali MCP."""
    safe_args = dict(args or {})
    try:
        if tool_name in ("get_service_inventory", "get_web_technologies", "verify_finding_safely"):
            is_target_allowed(str(safe_args.get("target", "")))
        elif tool_name == "get_subdomains":
            is_passive_target_allowed(str(safe_args.get("target", "")))
        elif tool_name in ("crawl_target_urls", "discover_hidden_paths", "find_js_secrets"):
            is_target_allowed(str(safe_args.get("target_url", "")))
            if safe_args.get("extra_targets"):
                allowed, _ = filter_allowed_targets(safe_args["extra_targets"], raise_if_all_blocked=False)
                safe_args["extra_targets"] = allowed
            if safe_args.get("extra_js_urls"):
                allowed_js, _ = filter_allowed_targets(safe_args["extra_js_urls"], raise_if_all_blocked=False)
                safe_args["extra_js_urls"] = allowed_js
        elif tool_name == "check_urls_liveness" and safe_args.get("targets"):
            allowed, blocked = filter_allowed_targets(safe_args["targets"], raise_if_all_blocked=True)
            safe_args["targets"] = allowed
    except PermissionError as exc:
        return safe_args, json.dumps({
            "status": "blocked_out_of_scope",
            "error": f"Windows pre-RPC scope guard blocked {tool_name}: {exc}",
        })
    return safe_args, None


def call_kali_mcp_tool(tool_name: str, args: dict) -> str:
    """
    بتفتح اتصال SSE مع سيرفر Kali، بتنادي الأداة المطلوبة، وبترجع النتيجة نص.
    دي الدالة الوحيدة اللي كل الـ Agents هتستخدمها للتواصل مع Kali.
    """
    safe_args, block_err = _enforce_windows_pre_rpc_scope(tool_name, args)
    if block_err:
        return block_err

    import nest_asyncio
    nest_asyncio.apply()

    async def _run():
        try:
            async with sse_client(MCP_SERVER_URL, sse_read_timeout=660) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    result = await session.call_tool(tool_name, arguments=safe_args)
                    text = result.content[0].text if result.content else ""
                    if getattr(result, "isError", False):
                        try:
                            json.loads(text)
                            return text
                        except Exception:
                            return json.dumps({"status": "failed", "error": text or "MCP tool returned an error"})
                    return text
        except Exception as e:
            return json.dumps({"status": "failed", "error": f"Error connecting to Kali MCP: {e}"})

    return asyncio.run(_run())


# =========================================================
# دالة تجهيز الـ LLM (LLM Factory)
# =========================================================
def get_llm(temperature: float = 0.0, **kwargs) -> LLM:
    """
    بترجع instance جديد من الـ LLM بالإعدادات المركزية.
    temperature=0 افتراضياً عشان نمنع الـ Hallucination (الموديل ميخترعش).
    بنستخدم دالة بدل متغير عام عشان مرونة per-agent.
    **kwargs بتسمح نمرر أي إعدادات تانية مستقبلاً من غير ما نعدّل الدالة.
    """
    return LLM(
        model=OLLAMA_MODEL,
        base_url=OLLAMA_URL,
        context_window_size=8192,
        temperature=temperature,
        **kwargs
    )

# =========================================================
# سياق الجلسة الموحّد (Shared Run Context)
# =========================================================
_CURRENT_RUN_ID = ""

def set_run_id(run_id: str) -> None:
    """الـ Orchestrator بيناديها مرة واحدة قبل تشغيل الوكلاء."""
    global _CURRENT_RUN_ID
    _CURRENT_RUN_ID = run_id

def get_run_id() -> str:
    """كل tool wrapper بتقرا منها عشان تمرر نفس run_id لـ Kali."""
    return _CURRENT_RUN_ID


_PRIORITY_WEB_TARGETS: list = []
_ACTIVE_HOST: str = ""


def set_active_host(host: str | None) -> None:
    """Locks the exact authorized active_host from recon_manager so Nmap never hallucinates an IP."""
    global _ACTIVE_HOST
    _ACTIVE_HOST = (host or "").strip()


def get_active_host() -> str:
    return _ACTIVE_HOST


def set_priority_web_targets(targets: list | None) -> None:
    """بيحدّث قائمة الـ live URLs المختارة بعد httpx/decide_after_httpx لتوجيه Katana و dirsearch."""
    global _PRIORITY_WEB_TARGETS
    _PRIORITY_WEB_TARGETS = list(
        dict.fromkeys(str(t).strip() for t in (targets or []) if t and str(t).strip())
    )


def get_priority_web_targets() -> list:
    """بترجع قائمة الـ priority live URLs للـ Agents في المرحلة 3."""
    return list(_PRIORITY_WEB_TARGETS)