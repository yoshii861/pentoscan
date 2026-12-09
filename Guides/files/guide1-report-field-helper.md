# 📋 Pentest Report Field Helper Guide
**How to fill in every section of your Penetration Test Report Tool**

---

> **Who is this for?**
> This guide walks you through every field in the report generator — what it means, why it matters, and exactly what to write. Follow it step by step before you click "Generate Report."

---

## STEP 1 — Branding

This section sets up the identity of the report. It appears on the cover page and header of every page.

---

### Firm Name
**What it is:** The name of your security consultancy or team producing the report.

**What to write:** Your company's full legal or trading name.

**Example:**
```
RedCell Security Ltd
```

---

### Client / Target Organisation
**What it is:** The name of the company or individual who commissioned the penetration test.

**What to write:** Their full organisation name as they'd want it to appear on a formal document.

**Example:**
```
Acme Corporation
```

---

### Firm Logo
**What it is:** Your company's logo that appears in the top-left of the cover page.

**What to do:** Upload a PNG or JPG file. Use a version with a transparent background if possible for the cleanest look.

**Tip:** If you don't have a logo yet, leave it blank — the firm name will display as text instead.

---

### Client Logo *(optional)*
**What it is:** The client's logo, shown on the cover to personalise the report for them.

**What to do:** Ask the client for their logo file, or download it from their website. Transparent PNG preferred.

---

### Report Accent Colour
**What it is:** The highlight colour used throughout the report for headings, borders, and severity indicators.

**What to do:** Click the colour swatch or type a hex code. Match your firm's brand colour if you have one.

**Professional defaults:**
```
Navy blue:   #0A2463
Cyber blue:  #00C2FF
Red:         #FF2D55
Green:       #00FF88
```

---

## STEP 2 — Engagement Details

This is the metadata of the engagement. It goes on the cover page and is referenced throughout the report.

---

### Report Title
**What it is:** A descriptive name for this specific test.

**What to write:** Include the target system type and test type.

**Examples:**
```
Web Application Penetration Test — Customer Portal
External Network Penetration Test
Active Directory Red Team Assessment
Mobile Application Security Review
```

---

### Report ID / Reference
**What it is:** A unique identifier you assign to track this report internally.

**Format suggestion:** `[FIRM INITIALS]-[YEAR]-[SEQUENTIAL NUMBER]`

**Examples:**
```
RC-2026-041
SEC-2026-007
PENTEST-2026-Q2-003
```

---

### Report Date
**What it is:** The date the report was finalised and delivered to the client.

**What to write:** Use the format shown in the date picker (YYYY-MM-DD). This is usually today's date or the delivery date.

---

### Version
**What it is:** The version number of this report document.

**What to write:**
- `1.0` — Initial draft delivered to client
- `1.1` — Minor corrections made
- `2.0` — Major revision after retest

---

### Test Start Date / Test End Date
**What it is:** The actual calendar dates during which testing was conducted.

**Important:** These are the dates you were *actively testing*, not the project start/end. Keep accurate records — the client may need these for compliance purposes.

---

### Test Type
**What it is:** Describes how much information you were given before testing began.

| Option | What it means |
|--------|--------------|
| **Black Box** | No prior knowledge. You start as a complete outsider. |
| **White Box** | Full knowledge — source code, architecture diagrams, credentials provided. |
| **Grey Box** | Partial knowledge — e.g. you have a standard user account but no admin access. |
| **Red Team** | Full adversarial simulation including physical, social engineering, and technical. |
| **Purple Team** | Red team working collaboratively with the client's defenders (blue team). |
| **Social Engineering** | Focused exclusively on phishing, vishing, pretexting, etc. |
| **Physical** | Testing physical security — locks, tailgating, badge cloning, etc. |

---

### Classification
**What it is:** How sensitive this document is. This appears on every page.

| Level | When to use |
|-------|------------|
| **CONFIDENTIAL** | Standard for most pentest reports. Do not share outside client organisation. |
| **RESTRICTED** | Extra sensitive — share only with named individuals. |
| **INTERNAL USE ONLY** | For internal security assessments only. |
| **TOP SECRET** | Government/defence engagements. |
| **UNCLASSIFIED** | Public-facing or low-sensitivity reports. |

**Default recommendation:** Use `CONFIDENTIAL` for all client-facing reports unless instructed otherwise.

---

### Lead Consultant
**What it is:** The primary tester responsible for this engagement.

**What to write:** Full name of the person who led the test and signs off on the report.

```
Example: Yoshii Tanaka
```

---

### Test Team Members
**What it is:** Any additional testers who contributed to the engagement.

**What to write:** Comma-separated list of full names.

```
Example: Alex Chen, Jordan Mills, Sam Okafor
```

---

## STEP 3 — Executive Summary

This section is written for **non-technical readers** — CEOs, board members, compliance officers. Avoid jargon. Explain the significance, not the technical detail.

---

### Engagement Overview
**What it is:** A 2–4 paragraph plain-English description of what was done and why.

**What to include:**
- What the test was (e.g. web app pentest)
- Who commissioned it and why
- What systems were tested
- What the overall goal was (find vulnerabilities before attackers do)

**Example:**
```
RedCell Security was engaged by Acme Corporation to conduct a grey-box web application 
penetration test of their customer-facing e-commerce portal (shop.acme.com). The 
assessment was performed between 1 April and 5 April 2026.

The objective was to identify security vulnerabilities that could be exploited by an 
external attacker to gain unauthorised access to customer data, manipulate transactions, 
or disrupt service availability.
```

---

### Key Findings Summary
**What it is:** A plain-English list of the most important issues found, without technical depth.

**What to include:** State the problem and its business consequence. Don't paste exploit code here.

**Example:**
```
The assessment identified 12 vulnerabilities across 4 severity levels:

- A critical SQL injection flaw that could allow an attacker to extract the entire 
  customer database, including payment data.
- A high-severity authentication bypass allowing access to admin functionality 
  without valid credentials.
- Several medium-severity issues relating to session management and information 
  disclosure.
```

---

### Overall Risk Rating
**What it is:** Your single overall risk verdict for this engagement.

**How to choose:**

| Rating | When to use |
|--------|------------|
| **Critical** | A finding exists that could cause catastrophic, immediate damage if exploited (e.g. unauthenticated RCE on production) |
| **High** | Serious vulnerabilities present with high exploitability and impact |
| **Medium** | Vulnerabilities present but require specific conditions or chaining to exploit |
| **Low** | Minor issues with limited real-world impact |
| **Informational** | Best practice recommendations only, no exploitable issues found |

**Tip:** Base this on your *highest severity finding*, not an average.

---

### Executive Recommendations
**What it is:** Your top 3–5 actions the client should take immediately, written for leadership.

**What to write:** Be direct and business-focused. Include priority order.

**Example:**
```
1. Immediately patch the SQL injection vulnerability in the login endpoint — 
   this poses a critical risk to customer data.
2. Enforce multi-factor authentication for all administrative accounts.
3. Engage a developer to conduct a security code review of the authentication module.
4. Implement a web application firewall (WAF) as a compensating control.
5. Schedule a retest within 30 days of remediation.
```

---

## STEP 4 — Scope & Methodology

This section documents exactly what was tested and how. It protects both you and the client legally and professionally.

---

### In-Scope Assets / Targets
**What it is:** Everything you had permission to test.

**What to write:** Be as specific as possible — IP ranges, domain names, application URLs, specific functionality.

**Example:**
```
- https://shop.acme.com (all authenticated and unauthenticated functionality)
- https://admin.acme.com
- IP Range: 203.0.113.0/24
- AWS S3 bucket: acme-customer-uploads.s3.amazonaws.com
```

**Important:** Only list things you *actually* had written permission to test.

---

### Out-of-Scope Items
**What it is:** Everything explicitly excluded from testing.

**What to write:** List anything adjacent to your targets that you did NOT test.

**Example:**
```
- Third-party payment processor (Stripe)
- acme.com main marketing website
- Mobile applications
- Internal employee intranet
- Any systems not listed above
```

---

### Testing Methodology
**What it is:** The structured approach you followed during the test.

**What to write:** Name the framework(s) used and briefly explain your phases.

**Example (PTES):**
```
Testing was conducted in accordance with the Penetration Testing Execution Standard (PTES).
Phases included: Pre-engagement, Intelligence Gathering, Threat Modelling, Vulnerability 
Analysis, Exploitation, Post-Exploitation, and Reporting.
```

**Example (OWASP):**
```
Web application testing followed the OWASP Testing Guide v4.2, covering all relevant 
test cases across the OWASP Top 10 vulnerability categories.
```

---

### Tools & Frameworks Used
**What it is:** A list of tools used during the engagement.

**What to write:** Tool name and version where possible.

**Common examples:**
```
Nmap 7.94 — Network discovery and port scanning
Burp Suite Pro 2024.6 — Web application testing
Metasploit Framework 6.3 — Exploitation framework
Nikto 2.1.6 — Web server scanner
SQLMap 1.7 — Automated SQL injection testing
BloodHound 4.3 — Active Directory attack path mapping
Gobuster 3.6 — Directory and DNS enumeration
Hydra 9.5 — Credential brute-forcing
Wireshark 4.2 — Network traffic analysis
```

---

### Constraints & Limitations
**What it is:** Anything that prevented you from testing as thoroughly as you would have liked.

**What to write:** Be honest — this protects you if issues are found later that you couldn't reach.

**Examples:**
```
- Testing was limited to business hours (09:00–17:00) to avoid production impact.
- The VPN connection was unstable on day 2, limiting testing of internal segments.
- Two target hosts were unreachable for the duration of the engagement.
- Time constraints limited the depth of testing on the payment module.
```

---

## STEP 5 — Findings

This is the core technical section of the report. Each finding should be complete and self-contained.

---

### Vulnerability Title
**What it is:** A short, descriptive name for the vulnerability.

**Format:** `[Vulnerability Type] in [Component/Location]`

**Examples:**
```
SQL Injection in Login Endpoint (/api/v1/auth)
Reflected XSS in Search Parameter
Insecure Direct Object Reference on Invoice Download
Unauthenticated Admin Panel Access
Default Credentials on Network Switch (192.168.1.254)
```

---

### Severity
**What it is:** How dangerous this finding is.

| Severity | CVSS Range | Meaning |
|----------|-----------|---------|
| **Critical** | 9.0–10.0 | Immediate exploitation risk, catastrophic impact |
| **High** | 7.0–8.9 | Significant risk, exploitation likely |
| **Medium** | 4.0–6.9 | Exploitable under certain conditions |
| **Low** | 0.1–3.9 | Minor issue, limited impact |
| **Info** | N/A | No exploitable risk, best practice recommendation |

---

### CVSS v3.1 Score
**What it is:** A standardised numerical score (0.0–10.0) for the vulnerability.

**How to get it:** Use the official CVSS calculator:
```
https://www.first.org/cvss/calculator/3.1
```

**Example scores:**
```
SQL Injection (network, no auth, full data access) → 9.8
XSS (reflected, requires user interaction) → 6.1
Information disclosure (server version) → 5.3
```

---

### CVSS Vector String
**What it is:** The machine-readable string that encodes how the CVSS score was calculated.

**Example:**
```
AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
```

**How to read it:**
```
AV:N  = Attack Vector: Network (remotely exploitable)
AC:L  = Attack Complexity: Low (no special conditions)
PR:N  = Privileges Required: None
UI:N  = User Interaction: None
S:U   = Scope: Unchanged
C:H   = Confidentiality Impact: High
I:H   = Integrity Impact: High
A:H   = Availability Impact: High
```

**Tip:** The CVSS calculator generates this string automatically. Copy and paste it directly.

---

### Affected Host / Component
**What it is:** Exactly where the vulnerability was found.

**What to write:** Be as specific as possible — IP, URL, parameter, function name.

**Examples:**
```
https://shop.acme.com/api/v1/auth — username parameter
192.168.1.10:8080 — Apache Tomcat manager interface
Windows Server 2019 — ACME-DC01 (192.168.10.5)
```

---

### Description
**What it is:** A technical explanation of the vulnerability — what it is and how it works.

**What to include:**
1. What the vulnerability is (define it)
2. Where exactly it exists
3. How you discovered it
4. What conditions are required to exploit it

**Example:**
```
A SQL injection vulnerability was identified in the username parameter of the 
authentication endpoint (/api/v1/auth). The application constructs SQL queries 
by directly concatenating user-supplied input without sanitisation or the use 
of parameterised queries.

An attacker can inject SQL syntax into the username field to manipulate the 
underlying database query, bypass authentication, or extract data from the 
database.
```

---

### Impact
**What it is:** What an attacker could actually achieve by exploiting this vulnerability.

**What to write:** Think about Confidentiality, Integrity, and Availability (CIA triad). What data could be stolen? What could be changed? What could be broken?

**Example:**
```
Successful exploitation of this vulnerability could allow an unauthenticated attacker to:

- Extract all records from the customer database, including names, email addresses, 
  and hashed passwords (Confidentiality)
- Modify or delete customer order records (Integrity)
- Bypass authentication and gain administrative access to the application (Integrity)
- In a worst case scenario, execute operating system commands via xp_cmdshell if 
  the database user has sufficient privileges (Full system compromise)
```

---

### Evidence / Proof of Concept
**What it is:** The proof that the vulnerability is real and exploitable.

**What to write:** Include the exact request/response, command used, or steps to reproduce. This is what differentiates a real finding from a scanner false positive.

**Example:**
```
The following HTTP request was used to bypass authentication:

POST /api/v1/auth HTTP/1.1
Host: shop.acme.com
Content-Type: application/json

{"username": "admin'--", "password": "anything"}

Response: HTTP 200 OK — authenticated as administrator

The injected payload (admin'--) comments out the password check in the SQL query,
granting access without valid credentials.
```

**Screenshot placeholder:** The tool will automatically insert a screenshot placeholder here. When finalising the report, replace it with your Burp Suite capture, terminal screenshot, or other visual evidence.

---

### Remediation Recommendation
**What it is:** Specific, actionable advice on how to fix this vulnerability.

**What to write:** Be precise. Don't just say "fix the input validation" — say *how*.

**Example:**
```
1. Replace all dynamic SQL queries with parameterised queries (prepared statements).
   
   Vulnerable code:
   query = "SELECT * FROM users WHERE username='" + username + "'"
   
   Fixed code (Python example):
   cursor.execute("SELECT * FROM users WHERE username = %s", (username,))

2. Implement an allowlist for input validation on all user-supplied fields.

3. Apply the principle of least privilege to database accounts — the application 
   user should not have DROP, CREATE, or EXECUTE permissions.

4. Deploy a WAF with SQL injection detection rules as a compensating control.

Reference: OWASP SQL Injection Prevention Cheat Sheet
https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
```

---

## STEP 6 — Remediation Summary

This section gives the client a consolidated action plan separate from the individual findings.

---

### Priority Remediation Actions
**What it is:** A ranked list of the most important fixes.

**What to write:** Pull the top items from your findings, ordered by severity.

**Example:**
```
IMMEDIATE (Critical):
1. Patch SQL injection in /api/v1/auth — use parameterised queries
2. Disable default credentials on all network devices

URGENT (High):
3. Enforce MFA on all administrative accounts
4. Remove unauthenticated admin panel exposure from the internet

SCHEDULED (Medium):
5. Update TLS configuration to disable TLS 1.0 and 1.1
6. Implement Content Security Policy (CSP) headers
```

---

### Suggested Remediation Timeline
**What it is:** Recommended timeframes for fixing each severity level.

**Standard industry timeline:**
```
Critical  → Immediate (within 24–72 hours)
High      → Within 14–30 days
Medium    → Within 60–90 days
Low       → Within the next release cycle or 6 months
Info      → At the organisation's discretion
```

---

### Retest / Verification Notes
**What it is:** Conditions under which you will verify the fixes have been applied.

**Example:**
```
RedCell Security recommends a retest engagement within 30 days of remediation 
completion for all Critical and High findings.

The retest will verify:
- The specific vulnerability can no longer be exploited using the original PoC
- The fix has not introduced new vulnerabilities
- Remediation has been applied to all affected instances, not just the tested endpoint

A retest report will be issued upon completion.
```

---

## STEP 7 — Appendix

Supporting material that adds value for technical readers or future reference.

---

### Glossary of Terms
**What it is:** Definitions of technical terms used in the report.

**Tip:** Include any acronym or term that a non-technical reader might not understand.

**Example entries:**
```
CVE (Common Vulnerabilities and Exposures): A public database of known security 
vulnerabilities maintained by MITRE.

CVSS (Common Vulnerability Scoring System): A standardised framework for rating 
the severity of security vulnerabilities on a scale of 0.0–10.0.

RCE (Remote Code Execution): A class of vulnerability that allows an attacker to 
run arbitrary commands on a target system from a remote location.

SQL Injection: A vulnerability where an attacker can insert malicious SQL code into 
a query to manipulate the application's database.

XSS (Cross-Site Scripting): A vulnerability where an attacker injects malicious 
scripts into web pages viewed by other users.
```

---

### References & CVE IDs
**What it is:** CVE identifiers, OWASP references, and CWE numbers linked to your findings.

**Example:**
```
CVE-2024-21338 — Windows Kernel Elevation of Privilege
CVE-2023-44487 — HTTP/2 Rapid Reset (DoS)
OWASP A03:2021 — Injection
OWASP A07:2021 — Identification and Authentication Failures
CWE-89 — Improper Neutralisation of Special Elements in SQL Commands
CWE-79 — Improper Neutralisation of Input During Web Page Generation (XSS)
```

---

### Tool Versions
**What it is:** Exact versions of tools used, for reproducibility and legal record.

**Example:**
```
Kali Linux 2024.1
Nmap 7.94SVN
Burp Suite Professional 2024.6.4
Metasploit Framework 6.3.48
SQLMap 1.7.11
BloodHound 4.3.1
Impacket 0.11.0
Gobuster 3.6.0
Nikto 2.1.6
Wireshark 4.2.3
```

---

### Additional Notes
**What it is:** Anything else relevant that doesn't fit elsewhere.

**Examples of what to include:**
- Special testing conditions or unusual findings
- Observations that aren't vulnerabilities but deserve attention
- Notes about systems that were inaccessible during testing
- Client communications relevant to the engagement

---

## Quick Reference Checklist

Use this before clicking Generate:

- [ ] Firm name and logo uploaded
- [ ] Client name and logo uploaded
- [ ] Accent colour set to match branding
- [ ] Report title is descriptive and specific
- [ ] Report ID assigned
- [ ] Test dates are accurate
- [ ] Test type correctly selected
- [ ] Classification level set
- [ ] Lead consultant name entered
- [ ] Executive Summary written in plain English
- [ ] Overall risk rating reflects highest finding severity
- [ ] All in-scope assets listed
- [ ] Methodology named and described
- [ ] All tools listed with versions
- [ ] Every finding has a title, severity, description, impact, evidence, and recommendation
- [ ] CVSS scores calculated and vectors copied
- [ ] Remediation timeline included
- [ ] Glossary covers all technical terms used
- [ ] CVE/CWE references linked to findings

---

*RedCell Security — Report Field Helper Guide v1.0*
