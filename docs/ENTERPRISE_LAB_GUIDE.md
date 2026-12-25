# دليل تشغيل المحاكاة الكاملة للفريق — NexusCorp Enterprise Lab

الموقع ده (`mega_enterprise_lab.py`) مصمّم كبيئة محاكاة محلية **متعددة المستويات (`Easy / Medium / Hard`) + فخاخ False Positives** عشان:
1. زمايلك في **Passive Scanner (`GP-27-FCDS`)** يعملوا Scan عليه ويطلعوا ملف JSON حقيقي.
2. تاخد إنت ملف الـ JSON بتاعهم وتدخّله في **VEXORA (Level 1 Triage → Level 2A Active Recon)** وتقارن النتايج بالـ Ground Truth!

---

## 1️⃣ تشغيل الموقع (على Kali أو Windows)

> **افتراضياً بيفتح على `127.0.0.1:9090` (Loopback فقط للأمان).**

```bash
python3 mega_enterprise_lab.py
```

*(لو هتشغّله على Kali وعايز Windows أو زمايلك يوصلوله داخل الشبكة المعزولة فقط، ضيف `--host 0.0.0.0`.)*

### اختياري: تفعيل الـ Virtual Hosts (علشان `httpx` و `WhatWeb` يشوفوا الـ 7 بورتالات)
ضيف السطر ده في `/etc/hosts` على **Kali** (أو `C:\Windows\System32\drivers\etc\hosts` لو بتجرب من Windows):
```text
127.0.0.1 nexuscorp.local api.nexuscorp.local admin.nexuscorp.local staging.nexuscorp.local dev.nexuscorp.local legacy.nexuscorp.local dead.nexuscorp.local
```
*(كل نطاقات `*.local` مسموحة تلقائياً في `safety_guard.py` بدون أي تعديل!)*

---

## 2️⃣ خطوة زمايلك (Passive Scanner — `GP-27-FCDS`)
1. يوجّهوا أداة الـ Passive Scanner بتاعتهم على:
   - `http://127.0.0.1:9090`
   - ويجرّبوا كمان المسارين دول لاختبار الدقة:
     - `http://127.0.0.1:9090/secure-checkout` *(CSP مشدّد بس ناقصه `frame-ancestors`)*
     - `http://127.0.0.1:9090/health` *(CORS سليم — المفروض ميتلقطش كـ vulnerability)*
2. يصدّروا الناتج كملف JSON (بنفس السكيما اللي `triage_parser.py` بيقراها، زي `lab_passive_output.json`) ويسمّوه مثلاً:
   `nexuscorp_passive_output.json`
3. يحطوا الملف جوه فولدر المشروع عندك على Windows: `d:\مشرووووووووع\nexuscorp_passive_output.json`.

---

## 3️⃣ خطوتك إنت (VEXORA — من أول Agent لآخر Agent)

### الطريقة الأسهل: من الـ Web Dashboard (`http://127.0.0.1:8050`)
1. اختر **Custom Target**
2. **Passive Domain (Subfinder):** `""` *(فاضي عشان ده لاب محلي، أو `civo.com` لو عايز تشغّل Subfinder معاه)*
3. **Active Host / IP (Nmap):** `127.0.0.1`
4. **Active Target URL:** `http://127.0.0.1:9090`
5. **Passive Scan JSON:** اختار `nexuscorp_passive_output.json` اللي زمايلك ادوهولك (واتأكد إن `Skip Level 1 Passive Triage` **مش متعلّم عليها**)
6. دوس **▶ Launch Pipeline**!

### أو من التيرمينال (CLI)
```powershell
python recon_manager.py --domain "" --host 127.0.0.1 --url http://127.0.0.1:9090 --passive nexuscorp_passive_output.json --httpx-limit 30
```

---

## 4️⃣ إزاي تقيّم أداء زمايلك والـ Agents بتوعك؟
راجع ملف الإجابة النموذجية: **`ENTERPRISE_LAB_GROUND_TRUTH.json`** وقارن:
- **Easy:** الـ Headers الأساسية، `jQuery 3.4.1`, `/.env`, `/.git/HEAD`, `/static/app.js` secrets, الـ links المباشرة.
- **Medium:** Cookies (`PHPSESSID` و `NEXUS_AUTH`), Reflected CORS على `/api/*`, 4 POST forms (`/login.php`, `/comment.php`, `/shop/checkout.php`, `/admin/settings.php`), `/static/auth.js`, `/invoices/payroll_2026.csv`, `/db_export.sql`.
- **Hard:**
  - SRI المختلط (`jquery` فيه `integrity` vs `bootstrap` مفيهوش)
  - `/static/chunks/internal-admin-7f3a.js` (مش موجود على `/` مباشرة!)
  - `/api/v2/admin/audit-export?tenant_id=2001` & `/legacy/CrmService.svc?wsdl` & `/libraries/pdfjs/web/viewer.html?file=manual.pdf`
  - `/admin/audit.log` (`401`) & `/server-status` (`403` بحجم > 0 — حقيقي مش WAF!)
- **False Positive Traps (لازم تتفلتر!):**
  - `/waf-blocked/*` (`403`, size `0`)
  - `/legacy-soft404`, `/admin%20/`, `/admin.` (`302 -> /error.aspx?err=0`)
  - `/static/vendor/moment.min.js`, `/static/vendor/polyfills-1234abcd.js`, `/static/ui-icons.js`
  - Cookie `NEXUS_THEME` السليم و endpoint `/health` السليم.
