#!/usr/bin/env python3
"""
mega_vuln_lab.py — Deliberately Vulnerable Local Lab for VEXORA
=====================================================================
WARNING: FOR AUTHORIZED LOCAL SECURITY TESTING ONLY! NEVER EXPOSE TO PUBLIC INTERNET.

Runs a lightweight, zero-dependency, multi-service vulnerable environment on Kali (or Windows)
designed to validate EVERY stage of VEXORA:
  - Nmap (-sV)        : Multi-port banners (HTTP Apache/2.4.49 on 8888, ProFTPD 1.3.1 on 2121, OpenSSH 4.7p1 on 2222)
  - WhatWeb           : Apache 2.4.49, PHP 7.4.3, WordPress 5.8.1 meta, jQuery 3.4.1, Cookies (PHPSESSID)
  - httpx             : Virtual-host routing (*.megalab.local) with distinct titles & dead-host testing
  - Katana            : Deep HTML links, POST forms, robots.txt, sitemap.xml, and JS files (-jc)
  - dirsearch         : Real sensitive paths (/.git/HEAD, /.env, /admin, /backup.zip, /config.php.bak, /swagger.json, /phpinfo.php)
  - SecretFinder      : Synthetic test secrets inside /static/app.js & /static/auth.js
  - Web Attack Mgr    : Real testable endpoints for IDOR, SQLi, XSS, CmdI, SSTI, Business Logic, SSRF, LFI, File Upload, JWT, CORS

Usage (on Kali):
    python3 mega_vuln_lab.py
    python3 mega_vuln_lab.py --port 8888 --host 0.0.0.0
"""
import argparse
import base64
import json
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# Synthetic Lab Dataset for IDOR / SQLi / Auth tests
LAB_USERS = {
    "101": {"id": 101, "username": "alice", "role": "user", "email": "alice@megalab.local", "api_quota": 100},
    "104": {"id": 104, "username": "charlie_admin", "role": "admin", "email": "admin@megalab.local", "secret_note": "FLAG{IDOR_ADMIN_LEAK_104}"},
    "105": {"id": 105, "username": "bob", "role": "user", "email": "bob@megalab.local", "api_quota": 50},
}

LAB_ORDERS = {
    "5001": {"order_id": 5001, "owner": "bob", "item": "Laptop", "total": 1200, "shipping_address": "Cairo Lab St 1"},
    "5002": {"order_id": 5002, "owner": "charlie_admin", "item": "HSM Hardware Key", "total": 9500, "shipping_address": "VIP Vault 9"},
}

LAB_PRODUCTS = [
    {"id": 1, "name": "Laptop Pro", "category": "electronics", "price": 1200},
    {"id": 2, "name": "USB Rubber Ducky", "category": "security", "price": 80},
    {"id": 3, "name": "WiFi Pineapple", "category": "security", "price": 200},
    {"id": 99, "name": "HIDDEN_INTERNAL_ADMIN_LICENSE", "category": "restricted", "price": 0},
]

# Synthetic dummy secrets for SecretFinder (intentionally non-real test patterns)
_STRIPE_TEST_PREFIX = "sk_" + "live_"
APP_JS_CONTENT = f"""// MEGA Lab Frontend Bundle (INTENTIONAL DUMMY LAB SECRETS FOR TESTING)
const LAB_CONFIG = {{
    appName: "MEGA VulnLab",
    apiBase: "/api",
    internalDebugEndpoint: "/api/internal/debug?token=lab_debug_991&uid=105",
    // Dummy test pattern matching SecretFinder google_api regex (AIza + 35 chars)
    googleMapsKey: "AIzaSyDummyLabTestKey000000000000000001",
    // Dummy test pattern matching SecretFinder stripe regex (assembled at runtime)
    billingKey: "{_STRIPE_TEST_PREFIX}000000000000000000MEGALAB"
}};

function loadUserProfile(uid) {{
    return fetch(`/api/user/${{uid}}/profile?uid=${{uid}}`).then(r => r.json());
}}
"""

AUTH_JS_CONTENT = """// MEGA Lab Auth Helper (INTENTIONAL DUMMY LAB SECRETS FOR TESTING)
const AUTH_CONFIG = {
    // Dummy test pattern matching SecretFinder AWS Access Key regex (AKIA + 16 chars)
    awsAccessKeyId: "AKIAIOSFODNN7MEGALAB",
    // Dummy JWT (alg=HS256, header.payload.sig)
    defaultToken: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYm9iIiwicm9sZSI6InVzZXIifQ.megalab_dummy_sig",
    db_password: "password=MegaLab_Dummy_DB_Pass_2026"
};
"""

JQUERY_DUMMY_JS = """/*! jQuery v3.4.1 | (c) JS Foundation */
window.jQuery = window.$ = function(s){ return { ready: function(f){ f(); } }; };
"""

SWAGGER_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "MEGA VulnLab API", "version": "1.0.0"},
    "paths": {
        "/api/user/{id}/profile": {"get": {"summary": "IDOR vulnerable user profile"}},
        "/api/order/{id}": {"get": {"summary": "IDOR vulnerable order details"}},
        "/api/admin/users": {"get": {"summary": "Broken JWT / Privilege Escalation"}},
        "/api/me": {"get": {"summary": "Issues sample JWT token"}},
        "/search.php": {"get": {"summary": "SQLi vulnerable search"}},
        "/feedback.php": {"get": {"summary": "Reflected XSS endpoint"}},
        "/proxy/fetch.php": {"get": {"summary": "SSRF vulnerable proxy"}},
        "/download.php": {"get": {"summary": "LFI / Path Traversal"}},
        "/tools/ping.php": {"get": {"summary": "Command injection diagnostic"}},
        "/render": {"get": {"summary": "SSTI template preview"}},
        "/upload.php": {"post": {"summary": "Unrestricted file upload"}},
        "/shop/checkout.php": {"post": {"summary": "Business logic flaws"}},
    },
}


class MegaVulnHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return "Apache/2.4.49 (Ubuntu)"

    def log_message(self, format, *args):
        if getattr(self.server, "verbose", False):
            super().log_message(format, *args)

    def _send_common_headers(self, content_type="text/html; charset=utf-8"):
        self.send_header("Content-Type", content_type)
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Set-Cookie", "PHPSESSID=megalab_sess_987654; Path=/")
        # Intentionally weak CSP (allows unsafe-inline)
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval' *")
        # Intentionally permissive CORS reflection (Misconfiguration)
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
        else:
            self.send_header("Access-Control-Allow-Origin", "*")

    def _reply(self, status: int, body, content_type: str = "text/html; charset=utf-8"):
        raw = body.encode("utf-8", errors="replace") if isinstance(body, str) else body
        self.send_response(status)
        self._send_common_headers(content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _reply_json(self, status: int, obj):
        self._reply(status, json.dumps(obj, indent=2), "application/json; charset=utf-8")

    def _read_body(self) -> str:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            return ""
        if length <= 0 or length > 1024 * 1024:
            return ""
        return self.rfile.read(length).decode("utf-8", errors="replace")

    def do_OPTIONS(self):
        self._reply(204, b"")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)
        host_hdr = (self.headers.get("Host") or "").split(":")[0].lower()

        # Virtual Host personalities for httpx testing
        if host_hdr == "admin.megalab.local" and path == "/":
            return self._reply(200, (
                "<!DOCTYPE html><html><head><title>MEGA Admin Portal</title>"
                "<meta name='generator' content='WordPress 5.8.1'></head>"
                "<body><h1>MEGA Admin Portal</h1>"
                "<a href='/admin/login.php'>Admin Login</a> | "
                "<a href='/api/admin/users'>Users API</a></body></html>"
            ))
        if host_hdr == "api.megalab.local" and path == "/":
            return self._reply(200, (
                "<!DOCTYPE html><html><head><title>MEGA API Gateway</title></head>"
                "<body><h1>MEGA API Gateway v1</h1>"
                "<a href='/swagger.json'>OpenAPI Spec</a> | "
                "<a href='/api/user/105/profile?uid=105'>Profile API</a></body></html>"
            ))
        if host_hdr == "dev.megalab.local" and path == "/":
            return self._reply(200, (
                "<!DOCTYPE html><html><head><title>MEGA Dev Staging</title></head>"
                "<body><h1>MEGA Dev Staging Environment</h1>"
                "<a href='/.env'>Environment File</a> | "
                "<a href='/phpinfo.php'>PHP Info</a></body></html>"
            ))

        # 1. Homepage (Rich links + forms + JS + WhatWeb tech fingerprints)
        if path == "/" or path == "/index.php":
            html = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>MEGA Shop VulnLab</title>
  <meta name="generator" content="WordPress 5.8.1" />
  <link rel="stylesheet" href="/static/bootstrap.min.css" />
  <script src="/static/jquery-3.4.1.min.js"></script>
  <script src="/static/app.js"></script>
  <script src="/static/auth.js"></script>
</head>
<body>
  <h1>MEGA VulnLab — Full Recon &amp; Web Attack Target</h1>
  <ul>
    <li><a href="/api/user/105/profile?uid=105">IDOR: User Profile 105</a></li>
    <li><a href="/api/order/5001?order_id=5001">IDOR: Order 5001</a></li>
    <li><a href="/search.php?q=laptop&amp;cat=electronics&amp;sort=price">SQLi: Product Search</a></li>
    <li><a href="/feedback.php?msg=Welcome&amp;name=Guest">XSS: Feedback</a></li>
    <li><a href="/tools/ping.php?host=127.0.0.1&amp;cmd=status">CmdI: Network Ping</a></li>
    <li><a href="/render?template=hello&amp;name=Guest">SSTI: Template Renderer</a></li>
    <li><a href="/proxy/fetch.php?url=http://127.0.0.1:8888/health&amp;webhook=http://127.0.0.1:8888/api/me">SSRF: URL Fetcher</a></li>
    <li><a href="/download.php?file=manual.pdf&amp;page=about">LFI: Download Manual</a></li>
    <li><a href="/shop/cart.php?item=1&amp;qty=1&amp;price=100">Business Logic: Cart</a></li>
    <li><a href="/upload.php">File Upload: Avatar</a></li>
    <li><a href="/login.php">Auth: Login</a></li>
    <li><a href="/api/me">JWT: Issue Token</a></li>
    <li><a href="/api/admin/users">PrivEsc: Admin Users</a></li>
    <li><a href="/swagger.json">API Docs (Swagger)</a></li>
  </ul>
  <form action="/login.php" method="POST">
    <input type="text" name="username" placeholder="Username" />
    <input type="password" name="password" placeholder="Password" />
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
</body>
</html>"""
            return self._reply(200, html)

        if path == "/health":
            return self._reply_json(200, {"status": "ok", "service": "mega_vuln_lab", "internal_secret": "FLAG{SSRF_INTERNAL_HEALTH}"})

        # 2. Crawler discovery files
        if path == "/robots.txt":
            return self._reply(200, "User-agent: *\nDisallow: /admin/\nDisallow: /backup.zip\nDisallow: /.git/\nDisallow: /api/internal/debug?token=1\n", "text/plain")
        if path == "/sitemap.xml":
            return self._reply(200, (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                '<url><loc>/search.php?q=test&amp;cat=all</loc></url>'
                '<url><loc>/api/user/105/profile?uid=105</loc></url>'
                '<url><loc>/download.php?file=manual.pdf</loc></url>'
                '</urlset>'
            ), "application/xml")

        # 3. Static JS / CSS (SecretFinder & WhatWeb)
        if path == "/static/app.js":
            return self._reply(200, APP_JS_CONTENT, "application/javascript")
        if path == "/static/auth.js":
            return self._reply(200, AUTH_JS_CONTENT, "application/javascript")
        if path == "/static/jquery-3.4.1.min.js":
            return self._reply(200, JQUERY_DUMMY_JS, "application/javascript")
        if path == "/static/bootstrap.min.css":
            return self._reply(200, "/*! Bootstrap v4.6.0 */\nbody{font-family:sans-serif;}\n", "text/css")

        # 4. Sensitive Files & Directories for dirsearch
        if path == "/.git/HEAD":
            return self._reply(200, "ref: refs/heads/main\n", "text/plain")
        if path == "/.env":
            return self._reply(200, "APP_ENV=staging\nDB_HOST=127.0.0.1\nDB_USER=root\nDB_PASS=MegaLabDummyPass2026\nJWT_SECRET=weaksecret123\n", "text/plain")
        if path in ("/admin", "/admin/", "/admin/login.php"):
            return self._reply(200, "<html><head><title>Admin Login</title></head><body><h2>Admin Panel</h2><form action='/admin/login.php' method='POST'><input name='user'><input name='pass' type='password'></form></body></html>")
        if path in ("/backup.zip", "/backup.bak", "/backup.tar.gz"):
            return self._reply(200, b"PK\x03\x04MEGA_LAB_DUMMY_BACKUP_ARCHIVE", "application/zip")
        if path in ("/config.php.bak", "/config.json"):
            return self._reply(200, "<?php $db_pass='MegaLabDummyConfigPass'; // FLAG{CONFIG_BAK} ?>", "text/plain")
        if path == "/phpinfo.php":
            return self._reply(200, "<html><head><title>phpinfo()</title></head><body><h1>PHP Version 7.4.3</h1><table><tr><td>System</td><td>Linux megalab</td></tr></table></body></html>")
        if path == "/swagger.json":
            return self._reply_json(200, SWAGGER_SPEC)
        if path == "/dashboard":
            return self._reply(403, "<html><body><h1>403 Forbidden - Admin Dashboard</h1></body></html>")

        # 5. IDOR Endpoints
        m_user = re.fullmatch(r"/api/user/(\d+)/profile", path)
        if m_user:
            uid = qs.get("uid", [m_user.group(1)])[0]
            user = LAB_USERS.get(uid)
            if user:
                return self._reply_json(200, user)
            return self._reply_json(404, {"error": "User not found"})

        m_order = re.fullmatch(r"/api/order/(\d+)", path)
        if m_order:
            oid = qs.get("order_id", [m_order.group(1)])[0]
            order = LAB_ORDERS.get(oid)
            if order:
                return self._reply_json(200, order)
            return self._reply_json(404, {"error": "Order not found"})

        if path == "/api/internal/debug":
            return self._reply_json(200, {"debug": True, "env": "staging", "token": qs.get("token", [""])[0]})

        # 6. SQLi Endpoint
        if path == "/search.php":
            q = qs.get("q", [""])[0]
            cat = qs.get("cat", [""])[0]
            if "'" in q or '"' in q or "'" in cat:
                if "1=1" in q or "or 1=1" in q.lower():
                    return self._reply_json(200, {"query": q, "results": LAB_PRODUCTS, "flag": "FLAG{SQLI_UNION_DUMP}"})
                return self._reply(500, (
                    "<html><body><b>Fatal error</b>: You have an error in your SQL syntax; "
                    f"check the manual that corresponds to your MySQL server version for the right syntax to use near '{q}' at line 1</body></html>"
                ))
            matches = [p for p in LAB_PRODUCTS if p["category"] != "restricted" and q.lower() in p["name"].lower()]
            return self._reply_json(200, {"query": q, "results": matches})

        # 7. Reflected XSS Endpoint
        if path == "/feedback.php":
            msg = qs.get("msg", [""])[0]
            name = qs.get("name", ["Guest"])[0]
            return self._reply(200, (
                f"<html><head><title>Feedback</title></head><body>"
                f"<h2>Feedback from {name}</h2><p>Message: {msg}</p>"
                f"<form action='/feedback.php' method='GET'><input name='name' value='{name}'><input name='msg' value='{msg}'></form>"
                f"</body></html>"
            ))

        # 8. Command Injection & SSTI
        if path == "/tools/ping.php":
            host = qs.get("host", ["127.0.0.1"])[0]
            cmd = qs.get("cmd", ["status"])[0]
            output = f"PING {host}: 64 bytes from {host}: icmp_seq=1 ttl=64 time=0.04 ms"
            if any(sep in host + cmd for sep in (";", "|", "&&", "`", "$(")):
                output += "\nuid=33(www-data) gid=33(www-data) groups=33(www-data) FLAG{CMDI_EXEC}"
            return self._reply(200, f"<html><body><pre>{output}</pre></body></html>")

        if path == "/render":
            tpl = qs.get("template", ["hello"])[0]
            name = qs.get("name", ["Guest"])[0]
            rendered = f"{tpl} {name}"
            if "{{7*7}}" in rendered or "${7*7}" in rendered:
                rendered = rendered.replace("{{7*7}}", "49").replace("${7*7}", "49") + " FLAG{SSTI_EVAL}"
            return self._reply(200, f"<html><body><div>Rendered: {rendered}</div></body></html>")

        # 9. SSRF Endpoint
        if path == "/proxy/fetch.php":
            target_u = qs.get("url", [""])[0] or qs.get("webhook", [""])[0]
            if "169.254.169.254" in target_u:
                return self._reply_json(200, {"ssrf": True, "metadata": {"iam_role": "mega-lab-ec2-admin", "flag": "FLAG{SSRF_CLOUD_META}"}})
            if "127.0.0.1" in target_u or "localhost" in target_u:
                return self._reply_json(200, {"ssrf": True, "fetched": target_u, "internal_data": "FLAG{SSRF_LOCALHOST}"})
            return self._reply_json(200, {"fetched": target_u, "status": "simulated_external_ok"})

        # 10. LFI / Path Traversal
        if path == "/download.php":
            fn = qs.get("file", ["manual.pdf"])[0]
            if "../" in fn or "etc/passwd" in fn:
                return self._reply(200, "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n# FLAG{LFI_PASSWD}\n", "text/plain")
            return self._reply(200, f"MEGA Lab Manual ({fn}) - Standard Documentation", "text/plain")

        # 11. Business Logic Cart GET
        if path == "/shop/cart.php":
            item = qs.get("item", ["1"])[0]
            try:
                qty = int(qs.get("qty", ["1"])[0] or 1)
                price = int(qs.get("price", ["100"])[0] or 100)
            except ValueError:
                return self._reply_json(400, {"error": "qty and price must be integers"})
            total = qty * price
            return self._reply_json(200, {"item": item, "qty": qty, "unit_price": price, "total_due": total, "note": "Negative qty or custom price accepted!"})

        # 12. Login / Upload GET forms
        if path == "/login.php":
            return self._reply(200, "<html><body><h2>Login</h2><form action='/login.php' method='POST'><input name='username'><input name='password' type='password'><button>Login</button></form></body></html>")
        if path == "/upload.php":
            return self._reply(200, "<html><body><h2>Avatar Upload</h2><form action='/upload.php' method='POST' enctype='multipart/form-data'><input type='file' name='avatar'><input name='filename'><button>Upload</button></form></body></html>")

        # 13. JWT & PrivEsc
        if path == "/api/me":
            hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
            pld = base64.urlsafe_b64encode(b'{"user":"bob","role":"user"}').decode().rstrip("=")
            return self._reply_json(200, {"user": "bob", "role": "user", "token": f"{hdr}.{pld}.megalab_sig"})

        if path == "/api/admin/users":
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                tok = auth.split(" ", 1)[1]
                parts = tok.split(".")
                if len(parts) >= 2:
                    try:
                        pad = "=" * (-len(parts[0]) % 4)
                        h_json = json.loads(base64.urlsafe_b64decode(parts[0] + pad))
                        ppad = "=" * (-len(parts[1]) % 4)
                        p_json = json.loads(base64.urlsafe_b64decode(parts[1] + ppad))
                        if h_json.get("alg", "").lower() == "none" or p_json.get("role") == "admin":
                            return self._reply_json(200, {"admin_access": True, "flag": "FLAG{JWT_ALG_NONE_PRIVESC}", "users": list(LAB_USERS.values())})
                    except Exception:
                        pass
            return self._reply_json(403, {"error": "Admin Bearer JWT required"})

        return self._reply(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_body()
        params = parse_qs(body, keep_blank_values=True)

        if path == "/login.php":
            u = params.get("username", [""])[0]
            p = params.get("password", [""])[0]
            if "'" in u or "or 1=1" in u.lower():
                return self._reply_json(200, {"logged_in": True, "user": "admin", "bypass": "SQLi Auth Bypass", "flag": "FLAG{SQLI_LOGIN}"})
            return self._reply_json(401, {"logged_in": False, "error": "Invalid credentials", "tried": u})

        if path == "/comment.php":
            author = params.get("author", ["Anon"])[0]
            comment = params.get("comment", [""])[0]
            return self._reply(200, f"<html><body><h3>Comment Saved</h3><p><b>{author}</b>: {comment}</p></body></html>")

        if path == "/shop/checkout.php":
            try:
                qty = int(params.get("qty", ["1"])[0] or 1)
            except ValueError:
                return self._reply_json(400, {"error": "qty must be an integer"})
            coupon = params.get("coupon", [""])[0]
            step = params.get("step", ["1"])[0]
            total = qty * 100 - (50 if coupon == "SAVE10" else 0)
            return self._reply_json(200, {"checkout_status": "completed", "step": step, "qty": qty, "total_charged": total, "flag": "FLAG{BUSINESS_LOGIC}" if (qty < 0 or step == "3") else ""})

        if path == "/upload.php":
            fn = params.get("filename", ["shell.php"])[0]
            return self._reply_json(200, {"uploaded": True, "saved_as": f"/uploads/{fn}", "warning": "Extension not validated!", "flag": "FLAG{UNRESTRICTED_UPLOAD}"})

        return self._reply(404, "Not Found")


def _banner_listener(host: str, port: int, banner: bytes, name: str):
    """Lightweight TCP listener returning a realistic service banner for Nmap -sV."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
        srv.listen(16)
    except OSError as e:
        print(f"  [!] Skipping {name} banner listener on port {port}: {e}")
        return

    print(f"  [+] {name:<12} listening on {host}:{port}")
    while True:
        try:
            conn, _ = srv.accept()
            conn.settimeout(2.0)
            try:
                conn.sendall(banner)
                conn.recv(256)
            except Exception:
                pass
            finally:
                conn.close()
        except Exception:
            break


def start_lab(host: str = "0.0.0.0", port: int = 8888, verbose: bool = False):
    print("=" * 65)
    print("  MEGA VULNERABLE LAB SERVER (Authorized Local Testbed)")
    print("=" * 65)

    # Start multi-service banner listeners in daemon threads for Nmap -sV
    services = [
        (2121, b"220 ProFTPD 1.3.1 Server (MEGA Lab) [127.0.0.1]\r\n", "FTP"),
        (2222, b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n", "SSH"),
    ]
    for p, banner, name in services:
        t = threading.Thread(target=_banner_listener, args=(host, p, banner, name), daemon=True)
        t.start()

    httpd = ThreadingHTTPServer((host, port), MegaVulnHandler)
    httpd.verbose = verbose
    print(f"  [+] HTTP WebApp  listening on http://{host}:{port} (Apache/2.4.49 + PHP/7.4.3)")
    print(f"  [+] Lab URL      : http://127.0.0.1:{port}")
    print("  [+] VirtualHosts : admin.megalab.local, api.megalab.local, dev.megalab.local")
    print("=" * 65)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Shutting down MEGA Vulnerable Lab...")
        httpd.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MEGA Deliberately Vulnerable Lab")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    start_lab(host=args.host, port=args.port, verbose=args.verbose)
