# Microfinance Platform Security Assessment — Task 3

**Project:** Ezitech Cybersecurity Internship (simulated microfinance platform assessment)  
**Task:** Manual Testing for Injection and Broken Access Control  
**Testing environment:** Local Ubuntu virtual machine, Docker-hosted Damn Vulnerable Web Application (DVWA), Burp Suite Community Edition  
**Target:** `http://127.0.0.1:4280` — localhost **only**  
**DVWA security mode:** Low  
**Assessment date:** 8 December 2026  

## Purpose and authorization

This is a training-only assessment of an intentionally vulnerable application running in an isolated local lab controlled by the intern. No real Ezitech infrastructure, customer information, banking accounts, or third-party systems were tested. Evidence contains DVWA sample identities, not real microfinance borrower data.

## Results

| Finding | Endpoint | Evidence | Provisional CVSS v3.1 |
|---|---|---|---|
| SQL injection | `/vulnerabilities/sqli/` | Syntax error and unintended multiple-record response | **8.1 High** |
| Reflected XSS | `/vulnerabilities/xss_r/` | Script reflected into HTML and a JavaScript alert executed | **5.4 Medium** |
| Broken access control / IDOR | `/vulnerabilities/bac/` | Client-controlled `user_id` cookie bypassed profile restriction | **4.3 Medium** |

**Read the full report:** [findings-report.md](findings-report.md)

## Evidence directory

- [`evidence/sql-injection/`](evidence/sql-injection/): original response, SQL syntax error, and multiple-record output.
- [`evidence/xss/`](evidence/xss/): Burp request and response, and browser execution.
- [`evidence/idor/`](evidence/idor/): access denied when IDs differ; another profile returned when client-side cookie is changed.
- [`evidence/context/`](evidence/context/): DVWA security mode used during the lab.

Screenshots were redacted to hide PHP session cookie values before publication. Do not upload unredacted captures or credentials.

## Method summary

1. Start the pre-existing local DVWA Docker lab (`sudo docker compose up -d` within the lab folder).
2. Access the site through the browser and capture relevant requests with Burp Suite.
3. Use **Repeater** to compare normal requests with controlled input changes and examine the responses.
4. Retain screenshots of both successful and denied outcomes; remove session tokens prior to publication.
5. Record observed behavior, limitations, tentative severity and recommended remediation in the findings report.

**Limitations:** This is a manual, DVWA Low-mode lab assessment, not a production security audit. Scores assume the stated scenario and should be revisited if the deployment, privileges, or impact change. Task 4 remediation and retesting remain outstanding; no fix is claimed here.

## Reporting standards

CVSS v3.1 base scores and vectors follow [FIRST](https://www.first.org/cvss/calculator/3-1). Remediation is based on the OWASP Cheat Sheet Series.
