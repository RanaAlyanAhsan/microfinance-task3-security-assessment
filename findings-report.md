# Task 3 — Manual Vulnerability Findings Report

**Assessment:** Microfinance Platform Security Recon and OWASP Top 10 Assessment  
**Client scenario:** Ezitech — simulated training assignment  
**Assessor:** Alyan Ahsan, Cybersecurity Intern  
**Tested application:** Docker-hosted DVWA on Ubuntu VM  
**Authorized target:** `http://127.0.0.1:4280` (localhost only)  
**Assessment date:** 8 December 2026  
**Application security setting:** DVWA **Low**  
**Tool:** Burp Suite Community Edition  
**Status:** Findings identified; remediation/retesting **not yet completed**

## Executive summary

Three vulnerabilities were demonstrated in an intentionally vulnerable local DVWA application: (1) a SQL injection allowing a modified search parameter to return multiple records, (2) reflected cross-site scripting that executed a simple JavaScript alert, and (3) an insecure direct object reference (IDOR) in which a user-controlled cookie affected authorization checks. These are **lab findings**, not proof of vulnerabilities in an actual microfinance platform or production service.

### Findings overview

| ID | Vulnerability | Risk | CVSS v3.1 vector | Evidence |
|---|---|---|---|---|
| F-01 | SQL Injection | **High — 8.1** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | [SQLi screenshots](evidence/sql-injection/) |
| F-02 | Reflected XSS | **Medium — 5.4** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` | [XSS screenshots](evidence/xss/) |
| F-03 | Broken Access Control / IDOR | **Medium — 4.3** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | [IDOR screenshots](evidence/idor/) |

*CVSS v3.1 values are provisional base scores for plausible scenarios, not measurements of an actual client deployment. For SQL injection, high confidentiality/integrity are possible impacts from unchecked query control, not proof that data was modified. For IDOR, the observed profile exposure supports low confidentiality impact, not financial-data compromise.*

---

## F-01 — SQL Injection in `id` parameter

**Endpoint:** `GET /vulnerabilities/sqli/`  
**Parameter:** `id` (query string)  
**CWE:** CWE-89, Improper Neutralization of Special Elements used in an SQL Command  
**Severity:** High (provisional CVSS 3.1 **8.1**)

### What was tested

A normal profile lookup was compared with an input containing a single quote and a boolean-true SQL condition. A single quote produced a MariaDB syntax error with internal file/line details. A modified condition returned records for several users instead of the single expected record.

**Representative normal request** (session cookie omitted):

```http
GET /vulnerabilities/sqli/?id=1&Submit=Submit HTTP/1.1
Host: 127.0.0.1:4280
```

**Representative test requests** (URL-encoded; session cookie omitted):

```http
GET /vulnerabilities/sqli/?id=1%27&Submit=Submit HTTP/1.1
Host: 127.0.0.1:4280
```

```http
GET /vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271&Submit=Submit HTTP/1.1
Host: 127.0.0.1:4280
```

### Observed response and evidence

- The quote test returned an SQL syntax error including internal PHP paths.
- The boolean test returned multiple sample account records, including admin, Gordon, Hack, Pablo, and Bob, rather than a single lookup result.
- [Normal response](evidence/sql-injection/03-repeater-normal-response.png) · [Syntax error](evidence/sql-injection/04-repeater-sql-syntax-error.png) · [Multiple records](evidence/sql-injection/05-repeater-multiple-records.png)

**Evidence excerpt:** `First name: admin`, `First name: Gordon`, etc. appear in the modified response.

### Impact

In this local training build, an attacker can change the lookup logic and expose records beyond those requested. Depending on the affected database account's privileges and the real application's design, SQL injection can lead to broader data disclosure or unauthorized operations. The screenshots **do not establish** that the database was modified or that real borrowers were affected.

### Remediation

1. Use parameterized/prepared statements for every SQL query; never concatenate `id` into SQL strings.
2. Validate `id` as the expected type and enforce server-side authorization for the selected record.
3. Run the application with a least-privileged database account.
4. Log errors internally; display generic database errors to users.
5. Retest with original and modified requests after remediation.

**Reference:** [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

---

## F-02 — Reflected Cross-Site Scripting (XSS)

**Endpoint:** `GET /vulnerabilities/xss_r/`  
**Parameter:** `name` (query string)  
**CWE:** CWE-79, Improper Neutralization of Input During Web Page Generation  
**Severity:** Medium (provisional CVSS 3.1 **5.4**)

### What was tested

A controlled JavaScript alert was supplied in the `name` query parameter. Burp Suite showed that the HTML response included the supplied script, and the browser displayed the alert during rendering.

**Representative test request** (URL-encoded; session cookie omitted):

```http
GET /vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E HTTP/1.1
Host: 127.0.0.1:4280
```

### Observed response and evidence

**Relevant HTML response fragment:**

```html
<pre>Hello <script>alert(1)</script></pre>
```

- [Burp response showing the reflected script](evidence/xss/02-repeater-reflected-script.png)
- [Browser showing JavaScript alert](evidence/xss/03-browser-alert-executed.png)

### Impact

An attacker who can make a user open a crafted URL may cause untrusted script to run in the user's browser in the application's origin. Possible consequences depend on authentication design, user interaction and browser defenses; no token theft or account takeover was attempted or demonstrated here.

### Remediation

1. Apply context-appropriate output encoding when displaying user-controlled text in HTML.
2. Use safe templating/DOM APIs that treat input as text rather than HTML.
3. Validate input by data type/length as a complementary control, not as the primary defense.
4. Deploy a restrictive Content Security Policy as defense in depth.
5. Retest in the browser to verify the script is displayed harmlessly (or rejected), never executed.

**Reference:** [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

---

## F-03 — Broken Access Control / Insecure Direct Object Reference (IDOR)

**Endpoint:** `GET /vulnerabilities/bac/`  
**Parameters:** `user_id` query parameter and client-controlled `user_id` cookie  
**CWE:** CWE-639, Authorization Bypass Through User-Controlled Key  
**Severity:** Medium (provisional CVSS 3.1 **4.3**)

### What was tested

Burp Repeater was used with the same PHP session and a regular-user role. With `user_id=1` in the cookie but `user_id=2` in the query, the response said access was denied. Keeping the same session/role and changing **only the client-controlled `user_id` cookie to `2`** caused the profile for user 2 to be returned.

**Denied case** (PHP session value redacted):

```http
GET /vulnerabilities/bac/?user_id=2&action=View+Profile HTTP/1.1
Host: 127.0.0.1:4280
Cookie: PHPSESSID=[REDACTED]; security=low; user_role=regular_user; user_id=1
```

**Bypass case** (only `user_id` cookie changed):

```http
GET /vulnerabilities/bac/?user_id=2&action=View+Profile HTTP/1.1
Host: 127.0.0.1:4280
Cookie: PHPSESSID=[REDACTED]; security=low; user_role=regular_user; user_id=2
```

### Observed response and evidence

**Denied case:** `Access denied. You can only view your own profile.`  
**Bypass case:** `User ID: 2`, `Name: Gordon Brown`, `Current Role: regular_user`.

- [Access denied with cookie user_id=1](evidence/idor/01-access-denied-other-id.png)
- [Different user's profile visible with cookie user_id=2](evidence/idor/02-another-user-profile-displayed.png)

### Impact

The server appears to trust a user-supplied cookie for the identity/ownership check. In this local lab, that allows a regular-user session to view another sample profile. This demonstrates a read-only authorization bypass; changes to profiles and access to financial records were **not** demonstrated.

### Remediation

1. Derive user identity from a server-side authenticated session or verified token, not from a mutable `user_id` cookie.
2. Authorize every profile request on the server: the session principal must own the profile or have an explicitly permitted administrative role.
3. Deny by default and audit unauthorized access attempts.
4. Add regression tests that attempt to access another account by modifying path, query and cookie identifiers.

**Reference:** [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)

---

## Coverage, limitations, and next steps

- **Testing scope:** localhost only, intentionally vulnerable DVWA application in an Ubuntu VM/Docker lab.
- **Method:** manual inspection of HTTP request/response differences in Burp Suite Repeater and browser-rendered outcomes.
- **Not tested:** actual Ezitech systems, borrower data, production security settings, comprehensive automated SQLMap validation, other CVSS environmental factors, database modifications, or exploit chains.
- **Evidence handling:** raw PHP session cookie values were masked in the supplied screenshots. The report uses sanitized illustrative HTTP excerpts, with the relevant changed parameters preserved.
- **Task 4 outstanding:** apply or demonstrate appropriate fixes in the lab and capture before/after retest evidence; until then, all findings remain **open**.

## References and score basis

- [FIRST CVSS v3.1 calculator/specification](https://www.first.org/cvss/calculator/3-1)
- [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP IDOR Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
