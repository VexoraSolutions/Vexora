#!/usr/bin/env python3
"""
mega_enterprise_lab.py — NexusCorp Multi-Tier Local Security Testbed
====================================================================
FOR AUTHORIZED LOCAL ACADEMIC TESTING ONLY.
Default bind: 127.0.0.1:9090 (loopback-only). All endpoints return simulated
mock data (NO shell execution, NO host file reads, NO database queries,
NO outbound requests, NO real credentials).

Designed to exercise the FULL team workflow end-to-end:
  1) Teammates' Passive Scanner (GP-27-FCDS) -> exports passive_scan.json
  2) VEXORA Level 1 Triage (Agent_triage.py) -> Intel Brief
  3) VEXORA Level 2A Active Recon (Nmap, WhatWeb, httpx, Katana -fx,
     Dirsearch Tech-Aware, SecretFinder) + False-Positive Traps!
  4) VEXORA Web Attack Target Classification & Graph Seed (Easy / Medium / Hard)

Default Ports:
  - 9090 : Main WebApp & Multi-VHost Portal (Apache/2.4.49 + PHP/7.4.3 simulation)
  - 9091 : Secondary API Gateway HTTP mock (Nginx/1.20.1 + OpenAPI 3.0)
  - 2122 : Mock FTP Banner (ProFTPD 1.3.1)   [optional --no-banners to skip]
  - 2223 : Mock SSH Banner (OpenSSH_4.7p1)   [optional --no-banners to skip]
  - 3307 : Mock MariaDB Banner (10.3.22)     [optional --no-banners to skip]

Virtual Hosts (add to /etc/hosts or C:\\Windows\\System32\\drivers\\etc\\hosts):
  127.0.0.1 nexuscorp.local api.nexuscorp.local admin.nexuscorp.local
  127.0.0.1 staging.nexuscorp.local dev.nexuscorp.local legacy.nexuscorp.local
  127.0.0.1 dead.nexuscorp.local

Usage:
  python3 mega_enterprise_lab.py
  python3 mega_enterprise_lab.py --host 0.0.0.0 --port 9090   # only on isolated VM/LAN!
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# =====================================================================
# 1. Synthetic Mock Data (100% Dummy / Safe)
# =====================================================================

MOCK_USERS = {
    "101": {"id": 101, "username": "alice", "role": "user", "email": "alice@nexuscorp.local", "tier": "standard"},
    "104": {"id": 104, "username": "omar_admin", "role": "admin", "email": "admin@nexuscorp.local", "marker": "SIM_IDOR_ADMIN_104"},
    "105": {"id": 105, "username": "bob", "role": "user", "email": "bob@nexuscorp.local", "tier": "standard"},
}

MOCK_ORDERS = {
    "5001": {"order_id": 5001, "owner": "bob", "item": "Rail Controller Manual", "total": 250},
    "5002": {"order_id": 5002, "owner": "omar_admin", "item": "Enterprise HSM License", "total": 14500, "marker": "SIM_IDOR_ORDER_5002"},
}

MOCK_TENANTS = {
    "2001": {"tenant_id": 2001, "name": "Demo Tenant", "export_enabled": True},
    "1000": {"tenant_id": 1000, "name": "NexusCorp HQ (Internal)", "export_enabled": True, "marker": "SIM_HARD_TENANT_1000"},
}

MOCK_PRODUCTS = [
    {"id": 1, "name": "Cloud Gateway Pro", "category": "network", "price": 1200},
    {"id": 2, "name": "Edge Sensor Kit", "category": "iot", "price": 340},
    {"id": 3, "name": "Enterprise SIEM Node", "category": "security", "price": 4500},
    {"id": 99, "name": "SIM_INTERNAL_SKU_RESTRICTED", "category": "restricted", "price": 0},
]

# Easy JS Bundle (referenced directly on /)
_STRIPE_TEST_PREFIX = "sk_" + "live_"
APP_JS = f"""// NexusCorp Main Frontend Bundle (SIMULATION ONLY - SYNTHETIC DUMMY PATTERNS)
const NEXUS_CFG = {{
    env: "production-sim",
    apiBase: "/api",
    // Easy pattern: google_api regex (AIza + 35 chars)
    mapsClientKey: "AIzaSyNexusLabDummyKey00000000000000001",
    // Easy pattern: stripe_standard_api regex (assembled at runtime)
    billingTestKey: "{_STRIPE_TEST_PREFIX}000000000000000000NEXUS1",
    // Hint for deeper JS crawl (Hard tier chain)
    stagingChunk: "/static/chunks/internal-admin-7f3a.js",
    debugRoute: "/api/internal/debug?token=sim_debug_771&uid=105"
}};

function fetchProfile(uid) {{
    return fetch(`/api/user/${{uid}}/profile?uid=${{uid}}`).then(r => r.json());
}}
"""

# Medium JS Bundle (referenced directly on /)
AUTH_JS = """// NexusCorp Auth Module (SIMULATION ONLY - SYNTHETIC DUMMY PATTERNS)
const AUTH_CFG = {
    // Medium pattern: AWS Access Key ID regex (AKIA + 16 chars)
    awsAccessKeyId: "AKIAIOSFODNN7NEXUSLB",
    // Medium pattern: Dummy HS256 JWT
    sampleBearer: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYm9iIiwicm9sZSI6InVzZXIifQ.nexus_sim_dummy_sig",
    // Medium pattern: Config assignment
    db_password: "password=NexusLab_Dummy_DB_Pass_2026"
};
"""

# Hard JS Chunk (NOT directly linked on /; discovered via /staging, /sitemap.xml, or app.js)
HARD_ADMIN_CHUNK_JS = """// NexusCorp Internal Admin Chunk (HARD TIER - SIMULATION ONLY)
const ADMIN_INTERNAL = {
    // Valid Twilio Account SID format (AC + 32 hex chars) — synthetic dummy
    twilioAccountSid: "AC0000000000000000000000000000cafe",
    // Deep hidden API routes
    auditExportEndpoint: "/api/v2/admin/audit-export?tenant_id=2001",
    employeeListEndpoint: "/api/v2/employees?dept=finance",
    legacyWcfWsdl: "/legacy/CrmService.svc?wsdl"
};
"""

# Vendor / False Positive Trap JS Bundles (for testing SecretFinder FP filter accuracy!)
VENDOR_MOMENT_JS = """/*! moment.js dummy vendor bundle for FP-filter testing */
var MONTHS_FP_TRAP = "April_May_June_July_August_Septemb";
var SHORT_FP_TRAP  = "Apr_May_Jun_Jul_Aug_Sep_Oct_Nov_De";
"""

VENDOR_POLYFILL_JS = """/*! polyfills-1234abcd.js dummy runtime bundle for FP-filter testing */
function copyUrl(r, s) {
    var u = "password=r.password,s.host=r.host,s.port=r.port";
    var g = "Password:function(){return r.password}";
    return u + g;
}
"""

UI_ICONS_JS = """// UI Icons & Public Config (FP TRAPS — NOT real secrets!)
const UI_PUBLIC = {
    // Base64 SVG fragment (" fill=\"#B20F03\" d=\"M17.0") — must NOT be flagged as Twilio SID
    svgIconFragment: "aCBmaWxsPSIjQjIwRjAzIiBkPSJNMTcuMD",
    // Public reCAPTCHA site key (google_captcha) — public by design
    recaptchaSiteKey: "6LnIdpyjkdn8TYmrqNp5xw8SKjBQbYKhS-mgNSmM",
    // Generic API doc label — must NOT be flagged as authorization_api
    docLabel: "API specifications",
    // CSS route dictionary — must NOT be flagged as possible_Creds
    cssMap: 'password":"/stylesheets/client-changepassword.css","viewer":"/stylesheets/viewer.css"',
    // Bare UUID (not Heroku) — must NOT be flagged as Heroku API KEY
    entraTenantUuid: "e0fc8045-dafa-4bcc-96af-9d5e872b7d60",
    // X.509 cert parser symbol names — must NOT be flagged as authorization_basic
    asnSymbol: "BasicConstraints=function(){return 'BasicOCSPResponse';}"
};
"""

JQUERY_OLD_JS = """/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */
window.jQuery = window.$ = function(s){ return { ready: function(f){ f(); } }; };
"""

BOOTSTRAP_OLD_JS = """/*! Bootstrap v4.6.0 (https://getbootstrap.com/) */
window.Bootstrap = { VERSION: "4.6.0" };
"""

ENV_SAMPLE = """# NexusCorp Local Simulation Environment (DUMMY VALUES ONLY)
APP_NAME=NexusCorp-Local-Testbed
APP_ENV=staging_sim
DB_HOST=127.0.0.1
DB_PORT=3307
DB_USER=nexus_sim_user
DB_PASS=NexusSim_NotARealPass_2026
JWT_SECRET=nexus_sim_hs256_placeholder_key
"""

ROBOTS_TXT = """User-agent: *
Disallow: /admin/
Disallow: /internal-backup/
Disallow: /staging-api/
Disallow: /exports/
Disallow: /api/v2/employees
Sitemap: /sitemap.xml
"""

SITEMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://127.0.0.1:9090/</loc></url>
  <url><loc>http://127.0.0.1:9090/staging</loc></url>
  <url><loc>http://127.0.0.1:9090/api/v2/employees?dept=finance</loc></url>
  <url><loc>http://127.0.0.1:9090/api/v2/admin/audit-export?tenant_id=2001</loc></url>
  <url><loc>http://127.0.0.1:9090/legacy/CrmService.svc?wsdl</loc></url>
  <url><loc>http://127.0.0.1:9090/libraries/pdfjs/web/viewer.html?file=manual.pdf</loc></url>
  <url><loc>http://127.0.0.1:9090/static/chunks/internal-admin-7f3a.js</loc></url>
  <url><loc>http://127.0.0.1:9090/invoices/payroll_2026.csv</loc></url>
  <url><loc>http://127.0.0.1:9090/secure-checkout</loc></url>
</urlset>
"""

SECURITY_TXT = """Contact: security@nexuscorp.local
Preferred-Languages: en, ar
Policy: http://127.0.0.1:9090/.well-known/security.txt
# Simulated DNS note for Passive Scanner: _dmarc.nexuscorp.local TXT "v=DMARC1; p=none;"
"""

SWAGGER_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "NexusCorp Enterprise API (Simulation)", "version": "2.0.0"},
    "paths": {
        "/api/user/{id}/profile": {"get": {"summary": "Easy: IDOR candidate user profile"}},
        "/api/order/{id}": {"get": {"summary": "Easy: IDOR candidate order lookup"}},
        "/api/me": {"get": {"summary": "Medium: Sample JWT token issuer"}},
        "/api/admin/users": {"get": {"summary": "Medium: Role-protected admin listing"}},
        "/api/v2/employees": {"get": {"summary": "Hard: PII / Employee directory endpoint"}},
        "/api/v2/finance/ledger": {"get": {"summary": "Hard: Restricted financial ledger"}},
        "/api/v2/admin/audit-export": {"get": {"summary": "Hard: Multi-tenant audit export (IDOR)"}},
        "/search.php": {"get": {"summary": "Easy: Search query parameter endpoint"}},
        "/feedback.php": {"get": {"summary": "Easy: Message reflection endpoint"}},
        "/tools/ping.php": {"get": {"summary": "Medium: Simulated network diagnostic"}},
        "/render": {"get": {"summary": "Medium: Simulated template preview"}},
        "/proxy/fetch.php": {"get": {"summary": "Medium: Simulated URL fetcher"}},
        "/download.php": {"get": {"summary": "Medium: Simulated file download"}},
        "/upload.php": {"post": {"summary": "Medium: Simulated avatar upload"}},
        "/shop/cart.php": {"get": {"summary": "Medium: Business logic cart calculator"}},
        "/shop/checkout.php": {"post": {"summary": "Medium: Multi-step checkout form"}},
        "/legacy/CrmService.svc": {"get": {"summary": "Hard: Simulated WCF/SOAP metadata descriptor"}},
    },
}

MOCK_WSDL = """<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions name="CrmService" targetNamespace="http://nexuscorp.local/crm"
  xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
  xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <wsdl:message name="GetCustomerByIdRequest"><wsdl:part name="customerId" type="xs:int"/></wsdl:message>
  <wsdl:message name="ExportTenantReportRequest"><wsdl:part name="tenantId" type="xs:string"/></wsdl:message>
  <wsdl:portType name="ICrmService">
    <wsdl:operation name="GetCustomerById"><wsdl:input message="GetCustomerByIdRequest"/></wsdl:operation>
    <wsdl:operation name="ExportTenantReport"><wsdl:input message="ExportTenantReportRequest"/></wsdl:operation>
  </wsdl:portType>
</wsdl:definitions>
"""

CSV_PAYROLL_MOCK = """employee_id,full_name,department,role,email,salary_band
E1001,Demo User Alpha,Engineering,Engineer,alpha@nexuscorp.local,BAND_A
E1002,Demo User Beta,Finance,Analyst,beta@nexuscorp.local,BAND_B
E1003,Demo Admin Gamma,Security,Admin,gamma@nexuscorp.local,BAND_S
"""

SQL_BACKUP_MOCK = """-- NexusCorp Simulated Schema Backup (NO REAL DATA)
-- Table: sim_users (id, username, email, role, api_token_placeholder)
INSERT INTO sim_users VALUES (1, 'demo_alice', 'alice@nexuscorp.local', 'user', 'SIM_TOKEN_1');
"""

METRICS_MOCK = """# HELP nexus_http_requests_total Simulated HTTP requests count
# TYPE nexus_http_requests_total counter
nexus_http_requests_total{service="portal"} 4219
nexus_active_tenants 12
"""

# =====================================================================
# 2. HTML Pages (Easy / Medium / Hard)
# =====================================================================

HOME_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>NexusCorp Enterprise Portal — Simulation Testbed</title>
  <meta name="generator" content="WordPress 5.8.1" />
  <link rel="stylesheet" href="/static/bootstrap.min.css" />
  <!-- Mixed SRI test: first script has integrity, second script intentionally omits integrity -->
  <script src="/static/jquery-3.4.1.min.js" integrity="sha384-sim-placeholder-not-real"></script>
  <script src="/static/bootstrap-4.6.0.min.js"></script>
  <script src="/static/app.js"></script>
  <script src="/static/auth.js"></script>
  <script src="/static/ui-icons.js"></script>
  <script src="/static/vendor/moment.min.js"></script>
  <script src="/static/vendor/polyfills-1234abcd.js"></script>
</head>
<body>
  <h1>NexusCorp Enterprise Portal (Local Security Testbed)</h1>
  <p>Multi-tier simulation environment for Passive Scanner &amp; VEXORA Agents.</p>

  <h2>Easy &amp; Medium Endpoints</h2>
  <ul>
    <li><a href="/api/user/105/profile?uid=105">Profile 105 (IDOR Candidate)</a></li>
    <li><a href="/api/order/5001?order_id=5001">Order 5001 (IDOR Candidate)</a></li>
    <li><a href="/search.php?q=gateway&amp;cat=network&amp;sort=price">Product Search (SQLi Candidate)</a></li>
    <li><a href="/feedback.php?msg=Welcome&amp;name=Guest">Feedback Page (XSS Candidate)</a></li>
    <li><a href="/tools/ping.php?host=127.0.0.1&amp;cmd=status">Diagnostic Ping (CmdI Candidate)</a></li>
    <li><a href="/render?template=hello&amp;name=Guest">Template Preview (SSTI Candidate)</a></li>
    <li><a href="/proxy/fetch.php?url=http://127.0.0.1:9090/health&amp;webhook=http://127.0.0.1:9090/api/me">Webhook Fetcher (SSRF Candidate)</a></li>
    <li><a href="/download.php?file=manual.pdf&amp;page=about">Manual Download (LFI Candidate)</a></li>
    <li><a href="/shop/cart.php?item=1&amp;qty=1&amp;price=1200">Shopping Cart (Business Logic)</a></li>
    <li><a href="/upload.php">Avatar Upload</a></li>
    <li><a href="/api/me">Issue Demo JWT Token</a></li>
    <li><a href="/api/admin/users">Admin Users API (Role Check)</a></li>
    <li><a href="/swagger.json">OpenAPI / Swagger Specification</a></li>
    <li><a href="/staging">Staging Portal (Hard-Tier Discovery Entry)</a></li>
    <li><a href="/secure-checkout">Hardened Checkout (Strict-ish CSP Test)</a></li>
    <li><a href="/legacy/CrmService.svc?wsdl">Legacy WCF Service WSDL</a></li>
    <li><a href="/libraries/pdfjs/web/viewer.html?file=manual.pdf">PDF Viewer</a></li>
  </ul>

  <h2>POST Forms (Katana -fx Extraction)</h2>
  <form action="/login.php" method="POST">
    <input type="text" name="username" placeholder="Username" />
    <input type="password" name="password" placeholder="Password" />
    <input type="hidden" name="ReturnUrl" value="/portal" />
    <button type="submit">Login</button>
  </form>

  <form action="/comment.php" method="POST">
    <input type="text" name="author" placeholder="Author" />
    <input type="text" name="comment" placeholder="Comment" />
    <button type="submit">Post Comment</button>
  </form>

  <form action="/shop/checkout.php" method="POST">
    <input type="hidden" name="item_id" value="1" />
    <input type="number" name="qty" value="1" />
    <input type="text" name="coupon" value="SAVE10" />
    <input type="hidden" name="step" value="1" />
    <button type="submit">Checkout</button>
  </form>

  <form action="/admin/settings.php" method="POST">
    <input type="hidden" name="csrf_token" value="sim_csrf_missing_check" />
    <input type="text" name="webhook_url" value="http://127.0.0.1:9090/health" />
    <input type="text" name="export_format" value="csv" />
    <button type="submit">Save Settings</button>
  </form>
</body>
</html>
"""

STAGING_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>NexusCorp Staging Portal</title>
  <script src="/static/chunks/internal-admin-7f3a.js"></script>
</head>
<body>
  <h1>NexusCorp Staging &amp; Pre-Production</h1>
  <ul>
    <li><a href="/api/v2/admin/audit-export?tenant_id=2001">Audit Export (Hard IDOR)</a></li>
    <li><a href="/api/v2/employees?dept=finance">Employees Directory (PII)</a></li>
    <li><a href="/api/v2/finance/ledger?quarter=Q4">Finance Ledger</a></li>
    <li><a href="/metrics">Prometheus Metrics</a></li>
    <li><a href="/exports/customers.xlsx">Customer Export</a></li>
  </ul>
</body>
</html>
"""

SECURE_CHECKOUT_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>NexusCorp Secure Checkout</title></head>
<body>
  <h1>Checkout Portal (Tighter CSP Variant — Missing frame-ancestors)</h1>
  <p>Tests whether passive scanner catches missing frame-ancestors even when unsafe-inline is absent.</p>
</body>
</html>
"""


# =====================================================================
# 3. HTTP Handler (Multi-VHost + Simulation Routes)
# =====================================================================

class NexusEnterpriseHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49 (Ubuntu)"
    sys_version = ""

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    def _host(self) -> str:
        raw = self.headers.get("Host", "").lower().strip()
        return raw.split(":")[0]

    def _send_common_headers(self, content_type: str, body_len: int, profile: str = "weak"):
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(body_len))

        if profile == "legacy_iis":
            self.send_header("X-Powered-By", "ASP.NET")
            self.send_header("X-AspNet-Version", "4.0.30319")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        elif profile == "staging_node":
            self.send_header("X-Powered-By", "Express")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' *")
        elif profile == "secure_partial":
            # Tighter CSP (no unsafe-inline) but intentionally omits frame-ancestors
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        else:
            self.send_header("X-Powered-By", "PHP/7.4.3")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval' *")
            self.send_header("Set-Cookie", "PHPSESSID=nexus_sim_sess_9090; Path=/")
            self.send_header("Set-Cookie", "NEXUS_THEME=dark; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("Set-Cookie", "NEXUS_AUTH=sim_jwt_cookie; Path=/; HttpOnly")

        # CORS profiles
        origin = self.headers.get("Origin")
        path = urlparse(self.path).path
        if path == "/health":
            # Clean safe endpoint (no wildcard or reflected credentialed CORS)
            pass
        elif path.startswith("/api/") and origin:
            # Medium flaw: Reflected Origin + Credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        else:
            self.send_header("Access-Control-Allow-Origin", "*")

    def _reply(self, code: int, body, content_type: str = "text/html; charset=utf-8", profile: str = "weak", extra_headers: dict | None = None):
        if isinstance(body, (dict, list)):
            body_bytes = json.dumps(body, indent=2).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        elif isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            body_bytes = body

        self.send_response(code)
        self._send_common_headers(content_type, len(body_bytes), profile=profile)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body_bytes)

    def _make_demo_jwt(self, user: str = "bob", role: str = "user") -> str:
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        pay = base64.urlsafe_b64encode(json.dumps({"user": user, "role": role, "lab": True}).encode()).rstrip(b"=").decode()
        return f"{hdr}.{pay}.nexus_sim_signature"

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self._reply(204, b"", "text/plain")

    def do_GET(self):
        host = self._host()
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        # ---- Dead VHost (tests httpx liveness filtering) ----
        if host == "dead.nexuscorp.local":
            return self._reply(503, {"error": "Service Unavailable (dead vhost test)"})

        # ---- Distinct Multi-VHost Portals ----
        if path in ("/", "/index.html"):
            if host == "admin.nexuscorp.local":
                return self._reply(200, "<html><head><title>NexusCorp Admin Console</title></head><body><h1>Admin Console</h1><a href='/admin/login.php'>Sign In</a><a href='/admin/audit.log'>Audit Log</a></body></html>")
            if host == "api.nexuscorp.local":
                return self._reply(200, SWAGGER_SPEC)
            if host == "staging.nexuscorp.local":
                return self._reply(200, STAGING_HTML, profile="staging_node")
            if host == "dev.nexuscorp.local":
                return self._reply(200, "<html><head><title>NexusCorp Dev Sandbox</title></head><body><h1>Dev Portal</h1><a href='/phpinfo.php'>Debug Info</a><a href='/swagger.json'>API Spec</a></body></html>")
            if host == "legacy.nexuscorp.local":
                return self._reply(200, "<html><head><title>NexusCorp Legacy CRM</title></head><body><h1>Legacy ASP.NET Portal</h1><a href='/legacy/CrmService.svc?wsdl'>WCF WSDL</a></body></html>", profile="legacy_iis")
            return self._reply(200, HOME_HTML)

        # ---- False-Positive Traps (WAF 403 size=0 & Soft-404 Redirect) ----
        if path.startswith("/waf-blocked/"):
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path in ("/legacy-soft404", "/admin%20/", "/admin."):
            return self._reply(302, b"", "text/plain", extra_headers={"Location": "/error.aspx?err=0"})
        if path == "/error.aspx":
            return self._reply(200, "<html><title>Error</title><body><h1>Application Error (Soft-404 Trap)</h1></body></html>", profile="legacy_iis")

        # ---- Easy / Medium / Hard HTML Pages ----
        if path in ("/staging", "/staging/"):
            return self._reply(200, STAGING_HTML, profile="staging_node")
        if path in ("/secure-checkout", "/secure-checkout/"):
            return self._reply(200, SECURE_CHECKOUT_HTML, profile="secure_partial")
        if path == "/health":
            return self._reply(200, {"status": "ok", "service": "nexuscorp-enterprise-lab"})

        # ---- Static JS / CSS (Easy + Medium + Hard + FP Traps) ----
        static_map = {
            "/static/app.js": (APP_JS, "application/javascript"),
            "/static/auth.js": (AUTH_JS, "application/javascript"),
            "/static/chunks/internal-admin-7f3a.js": (HARD_ADMIN_CHUNK_JS, "application/javascript"),
            "/static/ui-icons.js": (UI_ICONS_JS, "application/javascript"),
            "/static/vendor/moment.min.js": (VENDOR_MOMENT_JS, "application/javascript"),
            "/static/vendor/polyfills-1234abcd.js": (VENDOR_POLYFILL_JS, "application/javascript"),
            "/static/jquery-3.4.1.min.js": (JQUERY_OLD_JS, "application/javascript"),
            "/static/bootstrap-4.6.0.min.js": (BOOTSTRAP_OLD_JS, "application/javascript"),
            "/static/bootstrap.min.css": ("/*! Bootstrap v4.6.0 */\nbody{font-family:sans-serif;}\n", "text/css"),
        }
        if path in static_map:
            body, ctype = static_map[path]
            return self._reply(200, body, ctype)

        # ---- Robots, Sitemap, OpenAPI, Security.txt, WSDL ----
        if path == "/robots.txt":
            return self._reply(200, ROBOTS_TXT, "text/plain")
        if path == "/sitemap.xml":
            return self._reply(200, SITEMAP_XML, "application/xml")
        if path in ("/swagger.json", "/openapi.json"):
            return self._reply(200, SWAGGER_SPEC)
        if path in ("/security.txt", "/.well-known/security.txt"):
            return self._reply(200, SECURITY_TXT, "text/plain")
        if path == "/legacy/CrmService.svc":
            if "wsdl" in parsed.query.lower():
                return self._reply(200, MOCK_WSDL, "application/xml", profile="legacy_iis")
            return self._reply(200, {"service": "CrmService", "hint": "Append ?wsdl"}, profile="legacy_iis")

        # ---- Dirsearch Sensitive Paths (Easy / Medium / Hard) ----
        if path == "/.env":
            return self._reply(200, ENV_SAMPLE, "text/plain")
        if path == "/.git/HEAD":
            return self._reply(200, "ref: refs/heads/main\n", "text/plain")
        if path in ("/admin", "/admin/", "/admin/login.php"):
            return self._reply(200, "<html><title>Admin Login</title><body><h1>NexusCorp Admin Panel</h1><form method='POST' action='/login.php'><input name='username'/><input name='password' type='password'/></form></body></html>")
        if path == "/phpinfo.php":
            return self._reply(200, "<html><title>phpinfo()</title><body><h1>PHP Version 7.4.3 (Simulated)</h1></body></html>")
        if path in ("/backup.zip", "/config.php.bak", "/config.json"):
            return self._reply(200, {"simulated_file": path, "note": "Mock sensitive backup artifact"})
        if path in ("/invoices/payroll_2026.csv", "/exports/customers.xlsx"):
            return self._reply(200, CSV_PAYROLL_MOCK, "text/csv")
        if path == "/db_export.sql":
            return self._reply(200, SQL_BACKUP_MOCK, "text/plain")
        if path == "/metrics":
            return self._reply(200, METRICS_MOCK, "text/plain")
        if path in ("/internal-backup/", "/staging-api/"):
            return self._reply(200, {"directory": path, "items": ["db_export.sql", "config.php.bak", "metrics"]})
        if path == "/admin/audit.log":
            return self._reply(401, {"error": "Unauthorized", "hint": "Bearer token required"})
        if path == "/server-status":
            return self._reply(403, {"error": "Forbidden", "component": "apache-mod-status", "note": "Non-empty 403 (real resource)"})

        # ---- Simulated API & Web Attack Surface Endpoints (Safe Mock Logic) ----
        m_user = re.fullmatch(r"/api/user/(\d+)/profile", path)
        if m_user:
            uid = qs.get("uid", [m_user.group(1)])[0]
            user = MOCK_USERS.get(uid, {"id": uid, "note": "No mock user for this ID"})
            return self._reply(200, {"simulated": True, "user": user})

        m_order = re.fullmatch(r"/api/order/(\d+)", path)
        if m_order:
            oid = qs.get("order_id", [m_order.group(1)])[0]
            order = MOCK_ORDERS.get(oid, {"order_id": oid, "note": "No mock order for this ID"})
            return self._reply(200, {"simulated": True, "order": order})

        if path == "/api/v2/admin/audit-export":
            tid = qs.get("tenant_id", ["2001"])[0]
            return self._reply(200, {"simulated": True, "tenant": MOCK_TENANTS.get(tid, {"tenant_id": tid, "note": "Unknown tenant"})})

        if path == "/api/v2/employees":
            dept = qs.get("dept", ["all"])[0]
            return self._reply(200, {"simulated": True, "department": dept, "records": [{"id": "E1001", "role": "Engineer"}, {"id": "E1003", "role": "Admin"}]})

        if path == "/api/v2/finance/ledger":
            return self._reply(401, {"simulated": True, "error": "Authentication required for ledger"})

        if path == "/api/me":
            return self._reply(200, {"simulated": True, "token": self._make_demo_jwt("bob", "user"), "role": "user"})

        if path == "/api/admin/users":
            auth = self.headers.get("Authorization", "")
            return self._reply(200, {"simulated": True, "auth_header_present": bool(auth), "users": list(MOCK_USERS.values())})

        if path == "/search.php":
            q = qs.get("q", [""])[0]
            matches = [p for p in MOCK_PRODUCTS if q.lower() in p["name"].lower() or not q]
            return self._reply(200, {"simulated": True, "query": q, "results": matches})

        if path == "/feedback.php":
            msg = html.escape(qs.get("msg", ["Welcome"])[0])
            name = html.escape(qs.get("name", ["Guest"])[0])
            return self._reply(200, f"<html><title>Feedback</title><body><h1>Hello {name}</h1><p>{msg}</p></body></html>")

        if path == "/tools/ping.php":
            target_h = qs.get("host", ["127.0.0.1"])[0]
            return self._reply(200, {"simulated": True, "host": target_h, "note": "Mock diagnostic response (no OS command executed)"})

        if path == "/render":
            tpl = qs.get("template", ["hello"])[0]
            name = qs.get("name", ["Guest"])[0]
            return self._reply(200, {"simulated": True, "template": tpl, "name": name, "note": "Mock template preview (no eval executed)"})

        if path == "/proxy/fetch.php":
            target_u = qs.get("url", [""])[0]
            return self._reply(200, {"simulated": True, "requested_url": target_u, "note": "Mock fetcher (no outbound request made)"})

        if path == "/download.php":
            fname = qs.get("file", ["manual.pdf"])[0]
            return self._reply(200, {"simulated": True, "requested_file": fname, "note": "Mock download handler (no host file read)"})

        if path == "/libraries/pdfjs/web/viewer.html":
            fparam = html.escape(qs.get("file", ["manual.pdf"])[0])
            return self._reply(200, f"<html><title>PDF.js Viewer</title><body><h1>PDF Viewer (Simulated)</h1><p>file={fparam}</p></body></html>")

        if path == "/shop/cart.php":
            item = qs.get("item", ["1"])[0]
            qty = qs.get("qty", ["1"])[0]
            price = qs.get("price", ["1200"])[0]
            return self._reply(200, {"simulated": True, "item": item, "qty": qty, "unit_price": price})

        if path in ("/login.php", "/upload.php", "/comment.php", "/shop/checkout.php", "/admin/settings.php"):
            return self._reply(200, f"<html><title>{path}</title><body><h1>{html.escape(path)} (POST endpoint)</h1></body></html>")

        return self._reply(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        body_raw = self.rfile.read(max(0, min(length, 65536))).decode("utf-8", errors="replace")
        path = urlparse(self.path).path
        if path in ("/login.php", "/upload.php", "/comment.php", "/shop/checkout.php", "/admin/settings.php"):
            return self._reply(200, {
                "simulated": True,
                "endpoint": path,
                "received_bytes": len(body_raw),
                "note": "Mock POST handler (safe simulation)",
            })
        return self._reply(404, {"error": "POST endpoint not found"})


class SecondaryApiHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.20.1"
    sys_version = ""

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    def do_GET(self):
        body = json.dumps({"service": "NexusCorp API Gateway", "spec": "/swagger.json", "paths": list(SWAGGER_SPEC["paths"].keys())}, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _banner_listener(host: str, port: int, banner: bytes, name: str):
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(5)
        print(f"  [+] Mock {name:<8} banner on {host}:{port}")
        while True:
            conn, _ = srv.accept()
            try:
                conn.sendall(banner)
            except Exception:
                pass
            finally:
                conn.close()
    except OSError as exc:
        print(f"  [!] Skipped mock {name} on port {port}: {exc}")


def start_enterprise_lab(host: str = "127.0.0.1", port: int = 9090, api_port: int = 9091, banners: bool = True, verbose: bool = False):
    print("=" * 72)
    print("  NEXUSCORP ENTERPRISE LAB — Multi-Tier Local Simulation Testbed")
    print("  (Safe Mock Data Only — Zero Shell Exec / Host FS / Outbound Calls)")
    print("=" * 72)

    if banners:
        for p, b, name in (
            (2122, b"220 ProFTPD 1.3.1 Server (NexusCorp Sim)\r\n", "FTP"),
            (2223, b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n", "SSH"),
            (3307, b"\x4a\x00\x00\x00\x0a5.5.5-10.3.22-MariaDB-NexusSim\x00", "MariaDB"),
        ):
            threading.Thread(target=_banner_listener, args=(host, p, b, name), daemon=True).start()

    try:
        api_srv = ThreadingHTTPServer((host, api_port), SecondaryApiHandler)
        api_srv.verbose = verbose
        threading.Thread(target=api_srv.serve_forever, daemon=True).start()
        print(f"  [+] Secondary API Gateway on http://{host}:{api_port} (nginx/1.20.1)")
    except OSError as exc:
        print(f"  [!] Skipped secondary API on {api_port}: {exc}")

    httpd = ThreadingHTTPServer((host, port), NexusEnterpriseHandler)
    httpd.verbose = verbose
    print(f"  [+] Main WebApp  on http://{host}:{port} (Apache/2.4.49 + PHP/7.4.3)")
    print(f"  [+] Direct URL   : http://127.0.0.1:{port}")
    print("  [+] VHosts       : nexuscorp.local, api., admin., staging., dev., legacy., dead.")
    print("=" * 72)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Shutting down NexusCorp Enterprise Lab...")
        httpd.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NexusCorp Multi-Tier Local Security Testbed")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1 loopback-only)")
    parser.add_argument("--port", type=int, default=9090, help="Primary HTTP port (default: 9090)")
    parser.add_argument("--api-port", type=int, default=9091, help="Secondary API Gateway port (default: 9091)")
    parser.add_argument("--no-banners", action="store_true", help="Disable mock FTP/SSH/MariaDB banner ports")
    parser.add_argument("--verbose", action="store_true", help="Print HTTP request logs")
    args = parser.parse_args()
    start_enterprise_lab(
        host=args.host,
        port=args.port,
        api_port=args.api_port,
        banners=not args.no_banners,
        verbose=args.verbose,
    )
