"""
test_full_recon_integration.py
==============================
Offline integration verification for the full VEXORA Level 1 + Level 2 Recon Pipeline:
- safety_guard (scope validation & batch filtering)
- parsers (httpx, katana, dirsearch, secretfinder)
- server MCP tools (with mocked CLI outputs + real FastMCP wrappers if fastmcp is available)
- recon_merge (full deterministic merge + Web Attack classification + Neo4j graph_seed)
- decisions (post_triage, post_httpx, post_katana, post_dirsearch, post_secretfinder, post_recon)
- recon_manager (scope + httpx target prep)
"""
import json
import os
import sys
import tempfile
import types
from unittest.mock import MagicMock, patch

# Mock heavy/Kali-only dependencies when absent in test Python
for mod_name in (
    "crewai",
    "crewai.tools",
    "mcp",
    "mcp.client",
    "mcp.client.sse",
    "mcp.client.session",
    "nest_asyncio",
    "xmltodict",
    "fastmcp",
):
    if mod_name not in sys.modules:
        try:
            __import__(mod_name)
        except ImportError:
            m = types.ModuleType(mod_name)
            if mod_name == "crewai.tools":
                def _tool(*a, **kw):
                    def _dec(fn):
                        return fn
                    return _dec
                m.tool = _tool
            elif mod_name == "crewai":
                m.Agent = MagicMock
                m.Task = MagicMock
                m.Crew = MagicMock
                m.Process = MagicMock(sequential="sequential")
                m.LLM = MagicMock
            elif mod_name == "fastmcp":
                class _DummyMCP:
                    def __init__(self, *a, **kw):
                        pass
                    def tool(self):
                        return lambda fn: fn
                m.FastMCP = _DummyMCP
            elif mod_name == "nest_asyncio":
                m.apply = lambda: None
            elif mod_name == "mcp.client.sse":
                m.sse_client = MagicMock()
            elif mod_name == "mcp.client.session":
                m.ClientSession = MagicMock()
            sys.modules[mod_name] = m

_KALI_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "kali_server"))
if os.path.isdir(_KALI_DIR) and _KALI_DIR not in sys.path:
    sys.path.insert(0, _KALI_DIR)

import safety_guard
import parsers
import server
import triage_parser
import recon_merge
import decisions
import recon_manager


def test_safety_guard():
    print("[1] Testing safety_guard...")
    assert safety_guard.is_target_allowed("172.17.0.2") is True
    assert safety_guard.is_target_allowed("http://172.17.0.2:8080/login") is True
    assert safety_guard.is_target_allowed("https://civo.com") is True
    assert safety_guard.is_target_allowed("https://api.staging.civo.com") is True

    try:
        safety_guard.is_target_allowed("https://google.com")
        raise AssertionError("google.com should have been blocked!")
    except PermissionError:
        pass

    allowed, blocked = safety_guard.filter_allowed_targets(
        ["https://app.civo.com", "https://evil.com", "http://172.17.0.2"]
    )
    assert allowed == ["https://app.civo.com", "http://172.17.0.2"]
    assert len(blocked) == 1 and blocked[0]["target"] == "https://evil.com"

    # Must not raise when raise_if_all_blocked=False
    a2, b2 = safety_guard.filter_allowed_targets(["https://cdn.external.com/a.js"], raise_if_all_blocked=False)
    assert a2 == [] and len(b2) == 1
    print("    ✅ safety_guard passed!")


def test_parsers_and_server():
    print("[2] Testing parsers & server tools (httpx, katana, dirsearch, secretfinder)...")
    tmp_dir = tempfile.mkdtemp(prefix="mega_recon_test_")
    run_id = "test_run_01"

    with patch.object(parsers, "RUNS_BASE", tmp_dir), patch.object(server, "RUNS_BASE", tmp_dir):
        # 2a. Subfinder artifacts (mock saved files)
        run_dir = os.path.join(tmp_dir, run_id)
        os.makedirs(run_dir, exist_ok=True)
        with open(os.path.join(run_dir, "subfinder_sensitive.json"), "w") as f:
            json.dump(["api.civo.com", "grafana.gcp.civo.com"], f)
        with open(os.path.join(run_dir, "subfinder_summary.json"), "w") as f:
            json.dump({
                "status": "success",
                "total_count": 100,
                "sensitive_count": 2,
                "sensitive_findings": ["api.civo.com", "grafana.gcp.civo.com"],
                "full_data_path": os.path.join(run_dir, "subfinder.json"),
            }, f)

        # 2b. httpx
        httpx_stdout = "\n".join([
            json.dumps({"url": "https://api.civo.com", "status_code": 200, "title": "API", "tech": ["Nginx"], "content_length": 512}),
            json.dumps({"url": "http://172.17.0.2", "status_code": 200, "title": "Metasploitable2", "tech": ["Apache", "PHP"], "content_length": 891}),
        ])
        with patch("parsers.subprocess.run", return_value=MagicMock(returncode=0, stdout=httpx_stdout, stderr="")):
            httpx_out = json.loads(server.check_urls_liveness(
                targets=["api.civo.com", "evil.com", "http://172.17.0.2"],
                run_id=run_id,
            ))
        assert httpx_out["status"] == "success"
        assert httpx_out["live_count"] == 2
        assert httpx_out["blocked_count"] == 1

        # 2c. katana (-fx form extraction + response.body HTML link/form fallback + multi-target)
        sample_lab_html = (
            "<html><body>"
            "<a href='/api/user/105/profile?uid=105'>Profile</a>"
            "<form action='/shop/checkout.php' method='POST'>"
            "<input type='hidden' name='item_id' value='1'><input name='qty'><input name='coupon'><input name='step'>"
            "</form></body></html>"
        )
        katana_stdout = "\n".join([
            json.dumps({
                "request": {"endpoint": "http://172.17.0.2/", "method": "GET"},
                "response": {"status_code": 200, "body": sample_lab_html},
            }),
            json.dumps({"request": {"endpoint": "http://172.17.0.2/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit", "method": "GET"}, "fields": ["id"]}),
            json.dumps({
                "request": {"endpoint": "http://172.17.0.2/login.php", "method": "POST", "body": "username=katana&password=test"},
            }),
            json.dumps({
                "request": {"endpoint": "http://172.17.0.2/feedback.php", "method": "GET"},
                "forms": [{"action": "/comment.php", "method": "POST", "fields": [{"name": "author"}, {"name": "comment"}]}],
            }),
            json.dumps({"request": {"endpoint": "http://172.17.0.2/view?file=report.pdf&url=http://127.0.0.1", "method": "GET"}}),
            json.dumps({"request": {"endpoint": "http://172.17.0.2/api/v1/users?ssn=123", "method": "GET"}}),
            json.dumps({"request": {"endpoint": "http://172.17.0.2/static/app.js", "method": "GET"}}),
        ])
        with patch("parsers.subprocess.run", return_value=MagicMock(returncode=0, stdout=katana_stdout, stderr="")) as mock_kat:
            kat_out = json.loads(server.crawl_target_urls(
                "http://172.17.0.2",
                run_id=run_id,
                extra_targets=["http://admin.megalab.local:8888", "https://evil.com"],
            ))
        kat_cmd = mock_kat.call_args[0][0]
        assert "-fx" in kat_cmd, f"Expected -fx in Katana cmd: {kat_cmd}"
        assert "-list" in kat_cmd, f"Expected -list for multi-target Katana: {kat_cmd}"
        assert len(kat_out.get("blocked_extra_targets", [])) == 1
        assert kat_out["status"] == "success"
        assert kat_out["forms_count"] == 4, f"Expected 4 form entries (3 POST + 1 GET fields), got {kat_out['forms_count']}: {kat_out.get('forms')}"
        post_forms = [f for f in kat_out["forms"] if f.get("method") == "POST"]
        assert len(post_forms) == 3, f"Expected 3 POST forms, got {post_forms}"
        for expected_param in ("id", "uid", "file", "username", "password", "author", "comment", "qty", "coupon", "step"):
            assert expected_param in kat_out["unique_param_names"], f"Missing param {expected_param}"
        assert "http://172.17.0.2/static/app.js" in kat_out["js_files"]

        # 2d. dirsearch — first test plain-text output (like Kali dirsearch produces when -O json falls back to plain)
        plain_dir_txt = (
            "# Dirsearch started Mon Dec  7 00:45:48 2026\n\n"
            "200   101B   http://172.17.0.2/.env\n"
            "200    21B   http://172.17.0.2/.git/HEAD\n"
            "200   512B   http://172.17.0.2/dump.sql\n"
            "200   128B   http://172.17.0.2/certs/server.pem\n"
            "302   192B   http://172.17.0.2/admin/login.php\n"
            "200   450B   http://172.17.0.2/upload.php\n"
        )
        dir_json_path = os.path.join(run_dir, "dirsearch.json")
        with open(dir_json_path, "w") as f:
            f.write(plain_dir_txt)
        with patch("parsers.subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as mock_dir_sub:
            dir_out = json.loads(server.discover_hidden_paths("http://172.17.0.2", run_id=run_id))
        cmd_used = mock_dir_sub.call_args[0][0]
        assert "--random-agent" in cmd_used
        ext_val = cmd_used[cmd_used.index("-e") + 1]
        assert "sql" in ext_val and "pem" in ext_val and "properties" in ext_val
        assert dir_out["status"] == "success"
        assert dir_out["interesting_count"] == 6
        sens_paths_str = " ".join(p["path"] for p in dir_out["sensitive_paths"])
        assert "/dump.sql" in sens_paths_str and "/certs/server.pem" in sens_paths_str
        # Verify dirsearch.json on disk was normalized to valid JSON!
        with open(dir_json_path, "r") as f:
            assert isinstance(json.load(f), list)

        # Also test JSON object format {"results": [...]} + WAF 403 (size=0) false-positive filtering
        with open(dir_json_path, "w") as f:
            json.dump({
                "results": [
                    {"url": "http://172.17.0.2/.git/HEAD", "status": 200, "content-length": 23},
                    {"url": "http://172.17.0.2/invoices/payroll.csv", "status": 200, "content-length": 888},
                    {"url": "http://172.17.0.2/admin/login.php", "status": 302, "content-length": 0},
                    {"url": "http://172.17.0.2/upload.php", "status": 200, "content-length": 450},
                    {"url": "http://172.17.0.2/.env", "status": 403, "content-length": 0},
                    {"url": "http://172.17.0.2/.aws/credentials", "status": 403, "content-length": 0},
                ]
            }, f)
        with patch("parsers.subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")):
            dir_out = json.loads(server.discover_hidden_paths("http://172.17.0.2", run_id=run_id))
        assert dir_out["status"] == "success"
        assert dir_out["waf_blocked_403_filtered"] == 2
        assert dir_out["interesting_count"] == 4
        assert any("/invoices/payroll.csv" in p["path"] for p in dir_out["sensitive_paths"])
        assert not any("/.aws/credentials" in p["path"] for p in dir_out["sensitive_paths"])

        # 2e. secretfinder (picks up katana's local js_file automatically + filters regex noise!)
        sf_stdout = (
            "[ + ] URL: http://172.17.0.2/static/app.js\n"
            "authorization_bearer\t->\tBearer eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.\n"
            "google_api\t->\tAIzaSyDummyKeyForIntegrationTest123\n"
            "google_captcha\t->\t6LnIdpyjkdn8TYmrqNp5xw8SKjBQbYKhS-mgNSmM\n"
            "twilio_account_sid\t->\taCBmaWxsPSIjQjIwRjAzIiBkPSJNMTcuMD\n"
            "authorization_api\t->\tAPI specifications\n"
            "possible_Creds\t->\tpassword\":\"/stylesheets/fluidtopicsclient-changepassword.css\"\n"
            "[ + ] URL: http://172.17.0.2/scripts/moment.min.js\n"
            "twilio_app_sid\t->\tApril_May_June_July_August_Septemb\n"
        )
        with patch("parsers.subprocess.run", return_value=MagicMock(returncode=0, stdout=sf_stdout, stderr="")):
            sf_out = json.loads(server.find_js_secrets("http://172.17.0.2", run_id=run_id))
        assert sf_out["status"] == "success"
        assert sf_out["secrets_count"] == 2
        assert sf_out["filtered_noise_count"] == 5

        # Also mock nmap & whatweb artifacts to run full recon_merge
        with open(os.path.join(run_dir, "nmap.json"), "w") as f:
            json.dump({
                "target_host": "172.17.0.2",
                "open_ports": [{"port": 80, "protocol": "tcp", "service": "http", "product": "apache", "version_normalized": "2.2.8", "version_known": True}],
                "status": "success",
            }, f)
        with open(os.path.join(run_dir, "whatweb.json"), "w") as f:
            json.dump({
                "target_url": "http://172.17.0.2",
                "web_fingerprints": ["Apache 2.2.8", "PHP 5.2.4"],
                "web_technologies": [{"name": "Apache", "version": "2.2.8", "version_known": True}],
                "status": "success",
            }, f)

        print("    ✅ All 4 new tools parsed and persisted cleanly via server.py!")
        return tmp_dir, run_id


def test_merge_decisions_and_manager(tmp_dir, run_id):
    print("[3] Testing recon_merge, web_attack_targets, Neo4j graph_seed, and decisions...")
    with patch.object(parsers, "RUNS_BASE", tmp_dir):
        def _fake_mcp(tool_name, args):
            if tool_name == "get_artifact":
                p = args["path"].replace("~/mega_runs/", tmp_dir + "/")
                return json.dumps(parsers.read_artifact(p))
            return json.dumps({"status": "failed", "error": "unexpected call"})

        # Parse passive mock output for Level 1 Intel Brief
        parsed_passive = triage_parser.parse_passive_scan("mock_passive_output.json")
        intel_brief = {
            "target_info": parsed_passive["target"],
            "discovered_domains": parsed_passive["discovered_domains"],
            "exposed_secrets": parsed_passive["exposed_secrets"],
            "defense_profile": parsed_passive["defense_profile"],
            "high_critical_findings": parsed_passive["high_critical_findings"],
        }

        scope = recon_manager.build_scope(intel_brief=intel_brief)
        scope["run_id"] = run_id

        stages = [
            {"stage": "Subfinder", "status": "ran"},
            {"stage": "Nmap", "status": "ran"},
            {"stage": "WhatWeb", "status": "ran"},
            {"stage": "httpx", "status": "ran"},
            {"stage": "Katana", "status": "ran"},
            {"stage": "dirsearch", "status": "ran"},
            {"stage": "SecretFinder", "status": "ran"},
        ]

        with patch.object(recon_merge, "call_kali_mcp_tool", side_effect=_fake_mcp):
            report = recon_merge.build_unified_recon(run_id, scope, stages, intel_brief=intel_brief)

        assert not report["validation"]["errors"], f"Unexpected errors: {report['validation']['errors']}"
        assert report["artifact_status"] == {
            "nmap": "success",
            "whatweb": "success",
            "subfinder": "success",
            "httpx": "success",
            "katana": "success",
            "dirsearch": "success",
            "secretfinder": "success",
        }
        assert report["counts"]["live_urls"] == 2
        assert report["counts"]["crawled_urls"] == 10
        assert report["counts"]["forms"] == 4
        assert report["counts"]["hidden_interesting_paths"] == 4
        assert report["counts"]["pii_sensitive_endpoints"] >= 4
        assert report["counts"]["js_secrets"] == 2

        wat = report["attack_surface"]["web_attack_targets"]
        assert len(wat["idor"]) >= 4, f"Expected IDOR candidates including PII paths, got {wat['idor']}"
        assert len(wat["sqli"]) >= 1
        assert len(wat["business_logic"]) >= 1, "Expected checkout POST form in business_logic"
        assert wat["xss"]["csp_allows_unsafe_inline"] is True
        assert len(wat["ssrf"]) == 1
        assert len(wat["path_traversal_lfi"]) == 1
        assert len(wat["file_upload"]) == 1
        assert len(wat["sensitive_exposure_privesc"]) >= 5
        assert len(wat["pii_and_sensitive_endpoints"]) >= 4
        assert any("/api/v1/users" in x["url"] for x in wat["pii_and_sensitive_endpoints"])
        assert any("/invoices/payroll.csv" in x["url"] for x in wat["pii_and_sensitive_endpoints"])
        assert len(wat["auth_jwt_tokens"]) >= 4  # 2 JS + 2 Passive

        labels = {n["label"] for n in report["graph_seed"]["nodes"]}
        edges = {e["type"] for e in report["graph_seed"]["edges"]}
        expected_labels = {"Host", "Service", "WebApp", "Technology", "Domain", "Subdomain", "LiveURL", "Endpoint", "Parameter", "HiddenPath", "Secret", "DefenseFlaw"}
        expected_edges = {"HAS_SERVICE", "HOSTS_WEBAPP", "USES_TECH", "HAS_SUBDOMAIN", "IS_LIVE_URL", "HAS_ENDPOINT", "HAS_PARAM", "EXPOSES_PATH", "EXPOSES_SECRET", "HAS_DEFENSE_FLAW", "SHARED_CERT_SAN"}
        assert expected_labels.issubset(labels), f"Missing labels: {expected_labels - labels}"
        assert expected_edges.issubset(edges), f"Missing edges: {expected_edges - edges}"

        # Test decision functions with mocked CrewAI kickoff
        mock_crew_inst = MagicMock()
        mock_crew_inst.kickoff.return_value = '{"ok": true}'
        with patch.object(decisions, "call_kali_mcp_tool", side_effect=_fake_mcp), \
             patch.object(decisions, "Crew", return_value=mock_crew_inst):
            d_triage = decisions.decide_post_triage(run_id, intel_brief=intel_brief)
            d_httpx = decisions.decide_after_httpx(run_id)
            d_katana = decisions.decide_after_katana(run_id)
            d_dir = decisions.decide_after_dirsearch(run_id)
            d_sf = decisions.decide_after_secretfinder(run_id)
            d_recon = decisions.decide_after_recon(run_id)

        for name, d in [("triage", d_triage), ("httpx", d_httpx), ("katana", d_katana), ("dirsearch", d_dir), ("secretfinder", d_sf), ("recon", d_recon)]:
            assert d.get("ok") is True, f"Decision {name} failed: {d}"

        # Test _prepare_httpx_targets forward-slash formatting & Subfinder decision prioritization
        with patch.object(recon_manager, "call_kali_mcp_tool", side_effect=_fake_mcp):
            hp_file = recon_manager._prepare_httpx_targets(
                run_id, scope, priority_targets=["grafana.gcp.civo.com", "hallucinated-evil.com"]
            )
            assert "\\" not in hp_file and os.path.isfile(hp_file)
            with open(hp_file, "r", encoding="utf-8") as hpf:
                hp_lines = hpf.read().splitlines()
            assert hp_lines.index("grafana.gcp.civo.com") < hp_lines.index("api.civo.com")
            assert "hallucinated-evil.com" not in hp_lines

        # Test decide_after_httpx -> _select_priority_web_targets local vhost steering
        sample_httpx_data = {
            "live_urls": [
                {"url": "http://127.0.0.1:8888", "status_code": 200, "title": "MEGA Shop VulnLab"},
                {"url": "http://admin.megalab.local:8888", "status_code": 200, "title": "MEGA Admin Portal"},
                {"url": "http://api.megalab.local:8888", "status_code": 200, "title": "MEGA API Gateway"},
                {"url": "http://dev.megalab.local:8888", "status_code": 200, "title": "MEGA Dev Staging"},
                {"url": "https://www.civo.com", "status_code": 200, "title": "Civo"},
            ]
        }
        steered = recon_manager._select_priority_web_targets(
            {"active_url": "http://127.0.0.1:8888"},
            sample_httpx_data,
            {"priority_live_urls": ["http://admin.megalab.local:8888", "https://www.civo.com", "http://fake.local"]},
        )
        assert "http://127.0.0.1:8888" == steered[0]
        assert "http://admin.megalab.local:8888" in steered
        assert "http://api.megalab.local:8888" in steered
        assert "http://dev.megalab.local:8888" in steered
        assert "http://fake.local" not in steered
        assert "https://www.civo.com" not in steered

        # Test Agent_katana & Agent_dirsearch automatic extra_targets forwarding via mcp_client
        import mcp_client
        import Agent_katana
        import Agent_dirsearch
        mcp_client.set_run_id(run_id)
        mcp_client.set_priority_web_targets(["http://127.0.0.1:8888", "http://admin.megalab.local:8888"])
        kat_calls = []
        dir_calls = []
        with patch.object(Agent_katana, "call_kali_mcp_tool", side_effect=lambda t, a: (kat_calls.append((t, a)) or json.dumps({"status": "success", "total_urls": 1, "urls_with_params": 0, "forms_count": 0}))), \
             patch.object(Agent_dirsearch, "call_kali_mcp_tool", side_effect=lambda t, a: (dir_calls.append((t, a)) or json.dumps({"status": "success", "interesting_count": 1, "total_paths": 1}))):
            Agent_katana.katana_crawler_tool.func("http://127.0.0.1:8888") if hasattr(Agent_katana.katana_crawler_tool, "func") else Agent_katana.katana_crawler_tool("http://127.0.0.1:8888")
            Agent_dirsearch.dirsearch_tool.func("http://127.0.0.1:8888") if hasattr(Agent_dirsearch.dirsearch_tool, "func") else Agent_dirsearch.dirsearch_tool("http://127.0.0.1:8888")
        mcp_client.set_priority_web_targets([])
        assert kat_calls and kat_calls[0][1].get("extra_targets") == ["http://admin.megalab.local:8888"]
        assert dir_calls and dir_calls[0][1].get("extra_targets") == ["http://admin.megalab.local:8888"]

    print(f"    ✅ Merge & Graph Seed passed! Nodes={len(report['graph_seed']['nodes'])}, Edges={len(report['graph_seed']['edges'])}")
    print("    ✅ All 6 LLM decision points & recon_manager helper verified!")


def test_mega_vuln_lab_live():
    print("[4] Testing mega_vuln_lab.py & lab_passive_output.json live endpoints...")
    import threading
    import urllib.request
    import urllib.error
    from http.server import ThreadingHTTPServer
    import mega_vuln_lab

    # 4a. Passive lab output parsing
    parsed_lab = triage_parser.parse_passive_scan("lab_passive_output.json")
    assert "admin.megalab.local" in parsed_lab["discovered_domains"]["san_clean"]
    assert "dead.megalab.local" in parsed_lab["discovered_domains"]["san_clean"]
    assert len(parsed_lab["exposed_secrets"]) == 2
    assert parsed_lab["defense_profile"]["csp"]["allows_unsafe_inline"] is True

    # 4b. Test SAN virtual host injection into httpx_targets.txt
    lab_intel = {
        "target_info": parsed_lab["target"],
        "discovered_domains": parsed_lab["discovered_domains"],
        "exposed_secrets": parsed_lab["exposed_secrets"],
        "defense_profile": parsed_lab["defense_profile"],
        "high_critical_findings": parsed_lab["high_critical_findings"],
    }
    lab_scope = recon_manager.build_scope(
        manual_override={"passive_domain": "", "active_host": "127.0.0.1", "active_url": "http://127.0.0.1:8888"},
        intel_brief=lab_intel,
    )
    import shutil
    lab_run_id = "test_lab_httpx_tmp"
    hp = recon_manager._prepare_httpx_targets(lab_run_id, lab_scope)
    try:
        with open(hp, "r", encoding="utf-8") as f:
            targets_txt = f.read().splitlines()
        assert "http://127.0.0.1:8888" in targets_txt
        assert "http://admin.megalab.local:8888" in targets_txt
        assert "http://dead.megalab.local:8888" in targets_txt
    finally:
        shutil.rmtree(os.path.dirname(hp), ignore_errors=True)
        old_dir = os.path.expanduser("~/mega_runs/test_lab_httpx")
        if os.path.isdir(old_dir):
            shutil.rmtree(old_dir, ignore_errors=True)

    # 4c. Start ephemeral lab HTTP server & verify all endpoints
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mega_vuln_lab.MegaVulnHandler)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        req = urllib.request.Request(f"{base}/", headers={"Origin": "https://evil.test"})
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert "Apache/2.4.49" in resp.headers.get("Server", "")
            assert resp.headers.get("Access-Control-Allow-Origin") == "https://evil.test"
            assert resp.headers.get("Access-Control-Allow-Credentials") == "true"
            body = resp.read().decode("utf-8")
            assert "WordPress 5.8.1" in body

        # VirtualHost check
        vh_req = urllib.request.Request(f"{base}/", headers={"Host": "admin.megalab.local"})
        with urllib.request.urlopen(vh_req) as resp:
            assert "MEGA Admin Portal" in resp.read().decode("utf-8")

        # Dirsearch paths + 404 check
        for p in ("/.git/HEAD", "/.env", "/swagger.json", "/phpinfo.php", "/robots.txt"):
            with urllib.request.urlopen(f"{base}{p}") as resp:
                assert resp.status == 200

        for missing_p in ("/definitely_not_here_xyz",):
            try:
                urllib.request.urlopen(f"{base}{missing_p}")
                raise AssertionError("Expected 404!")
            except urllib.error.HTTPError as e:
                assert e.code == 404

        # SecretFinder JS files
        with urllib.request.urlopen(f"{base}/static/app.js") as r1, \
             urllib.request.urlopen(f"{base}/static/auth.js") as r2:
            js1 = r1.read().decode("utf-8")
            js2 = r2.read().decode("utf-8")
            assert "AIza" in js1 and "sk_live_" in js1
            assert "AKIA" in js2 and "Bearer " in js2

        # Vuln endpoints verification (IDOR, XSS, LFI, SSRF, SSTI, CmdI, Cart)
        assert "FLAG{IDOR_ADMIN_LEAK_104}" in urllib.request.urlopen(f"{base}/api/user/104/profile").read().decode()
        assert "canary999" in urllib.request.urlopen(f"{base}/feedback.php?msg=canary999").read().decode()
        assert "root:x:0:0:" in urllib.request.urlopen(f"{base}/download.php?file=../../etc/passwd").read().decode()
        assert "FLAG{SSRF_LOCALHOST}" in urllib.request.urlopen(f"{base}/proxy/fetch.php?url=http://127.0.0.1:8888/health").read().decode()
        assert "49" in urllib.request.urlopen(f"{base}/render?template=%7B%7B7*7%7D%7D").read().decode()
        assert "uid=33(www-data)" in urllib.request.urlopen(f"{base}/tools/ping.php?host=127.0.0.1;id").read().decode()
        assert "-200" in urllib.request.urlopen(f"{base}/shop/cart.php?qty=-2&price=100").read().decode()

        # JWT alg=none PrivEsc
        import base64
        tok = (
            base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
            + "."
            + base64.urlsafe_b64encode(b'{"user":"bob","role":"admin"}').decode().rstrip("=")
            + "."
        )
        jwt_req = urllib.request.Request(f"{base}/api/admin/users", headers={"Authorization": f"Bearer {tok}"})
        assert "FLAG{JWT_ALG_NONE_PRIVESC}" in urllib.request.urlopen(jwt_req).read().decode()

    finally:
        srv.shutdown()

    print("    ✅ mega_vuln_lab.py & lab_passive_output.json verified end-to-end!")


def test_regressions_and_security_fixes():
    print("[5] Testing security fixes & regression checks...")
    # 5a. IPv6, bare .local, and CLI-flag passive checks
    assert safety_guard.is_target_allowed("::1") is True
    assert safety_guard.is_target_allowed("http://[::1]:3000/") is True
    for bad in (".local", "8.8.8.8", "http://2001:4860:4860::8888"):
        try:
            safety_guard.is_target_allowed(bad)
            raise AssertionError(f"Expected {bad!r} to be blocked!")
        except PermissionError:
            pass
    for bad_passive in ("", " ", "-config /etc/passwd", "-o"):
        try:
            safety_guard.is_passive_target_allowed(bad_passive)
            raise AssertionError(f"Expected passive {bad_passive!r} to be blocked!")
        except PermissionError:
            pass

    # 5b. run_id path traversal rejected in parsers & server
    bad_rid = "../../tmp/escape"
    assert parsers.run_subfinder_scan("civo.com", run_id=bad_rid)["status"] == "failed"
    assert json.loads(server.check_urls_liveness(targets=["http://127.0.0.1"], run_id=bad_rid))["status"] == "failed"
    assert json.loads(server.find_js_secrets("http://127.0.0.1", run_id=bad_rid))["status"] == "failed"

    # 5c. extract_json handles prose with braces and multiple JSON objects
    parsed_j = decisions.extract_json('note {not json} -> {"ok": 1} trailing {x}')
    assert parsed_j == {"ok": 1}, f"Unexpected extract_json output: {parsed_j}"

    # 5d. file_upload does not falsely match 'important'
    wat = recon_merge.classify_web_attack_targets(
        crawled_urls=[{"url": "http://127.0.0.1/docs/important.html", "method": "GET", "fields": []}],
        hidden_paths=[],
        js_secrets=[],
        live_urls=[{"url": "http://127.0.0.1/"}],
    )
    assert wat["file_upload"] == [], f"False positive file_upload: {wat['file_upload']}"

    # 5e. Host-lock override in Agent_nmap
    import mcp_client
    import Agent_nmap
    mcp_client.set_active_host("www.stadlerrail.com")
    nmap_calls = []
    with patch.object(Agent_nmap, "call_kali_mcp_tool", side_effect=lambda t, a: (nmap_calls.append(a) or json.dumps({"status": "success", "open_ports": []}))):
        fn = Agent_nmap.nmap_scanner_tool.func if hasattr(Agent_nmap.nmap_scanner_tool, "func") else Agent_nmap.nmap_scanner_tool
        fn("82.165.9.125")
    mcp_client.set_active_host("")
    assert nmap_calls and nmap_calls[0]["target"] == "www.stadlerrail.com"

    # 5f. discover_deep_js_urls extracts nested chunks cleanly (mock fetcher)
    fake_pages = {
        "http://127.0.0.1:9090/sitemap.xml": "<urlset><url><loc>http://127.0.0.1:9090/staging</loc></url></urlset>",
        "http://127.0.0.1:9090/staging": '<script src="/static/chunks/internal-admin-7f3a.js"></script>',
        "http://127.0.0.1:9090/static/app.js": 'const x = "/static/chunks/extra-99.js";',
    }
    found_js = parsers.discover_deep_js_urls(
        "http://127.0.0.1:9090",
        base_js_urls=["http://127.0.0.1:9090/static/app.js"],
        fetcher=lambda u: fake_pages.get(u, ""),
    )
    assert "http://127.0.0.1:9090/static/chunks/internal-admin-7f3a.js" in found_js
    assert "http://127.0.0.1:9090/static/chunks/extra-99.js" in found_js

    # 5g. Masked secrets in SecretFinder
    assert parsers._mask_secret_value("AIzaSyDummyLabTestKey000000000000000001") == "AIza...0001"
    print("    ✅ Security fixes, host-lock, deep JS, masking & regressions passed!")


if __name__ == "__main__":
    test_safety_guard()
    tdir, rid = test_parsers_and_server()
    test_merge_decisions_and_manager(tdir, rid)
    test_mega_vuln_lab_live()
    test_regressions_and_security_fixes()
    print("\n🎉 FULL RECON INTEGRATION SUITE PASSED 100%!")
