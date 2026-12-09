# ◈ PentoScan

> **Automated PTES + OWASP penetration testing scanner for Kali Linux.** Point it at a
> URL, IP or CIDR range and it runs seven phases, from OSINT to report generation.
> It streams every tool's output to a live browser dashboard, **stops for explicit
> approval before any offensive tool runs**, and outputs a pre-filled JSON report
> plus a Markdown summary.

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Socket.IO-000000?logo=flask&logoColor=white)
![Kali](https://img.shields.io/badge/Kali%20Linux-built%20for-557C94?logo=kalilinux&logoColor=white)
![Methodology](https://img.shields.io/badge/PTES%20%2B%20OWASP%20WSTG-methodology-orange)
![License](https://img.shields.io/badge/License-MIT-green)

> ⚠️ **Authorised use only.** See [Authorised use only](#authorised-use-only) below.

---

## Quick start (Kali Linux)

```bash
git clone https://github.com/yoshii861/pentoscan.git
cd pentoscan
sudo bash install.sh            # installs the scanning tools + Python dependencies
# or, Python dependencies only:  pip install -r requirements.txt

python3 pentoscan.py https://target.example --skip-offensive
```

The dashboard opens automatically at **http://localhost:8888**.

```bash
python3 pentoscan.py https://target.example     # web application (URL)
python3 pentoscan.py 10.10.10.5                  # single host
python3 pentoscan.py 10.10.10.0/24               # CIDR range
python3 pentoscan.py target.example              # domain (https assumed)
```

---

## Scan phases

```
Phase 0 → Pre-flight checks       (tool detection, setup)
Phase 1 → OSINT & passive recon   (WHOIS, DNS, subdomains, crt.sh, theHarvester)
Phase 2 → Active recon            (Nmap quick + full + vuln scripts)
Phase 3 → Web application scan    (WhatWeb, SSLScan, headers, sensitive files, Nikto, Gobuster)
Phase 4 → Vulnerability analysis  (SMB, SSH, Searchsploit, service CVEs)
Phase 5 → Offensive testing ⏸     (SQLMap, Hydra — each needs explicit approval)
Phase 6 → Report generation       (JSON + Markdown)
```

Phases 0–4 run automatically. Phase 5 pauses before **each** offensive tool and waits
for a yes in the dashboard or the terminal. Use `--skip-offensive` to leave it out entirely.

## Flags

| Flag | Description |
|------|-------------|
| `--skip-offensive` | Skip SQLMap and Hydra entirely (recommended while learning) |
| `--no-ui` | Terminal only, no browser dashboard (approvals are typed at the prompt) |
| `--port 8888` | Dashboard port (default: 8888) |
| `--host 127.0.0.1` | Dashboard interface (default: this machine only; see below) |
| `--output ./results` | Output directory (default: `./output`) |

---

## Safety design

PentoScan is built to keep active testing inside the operator's control:

- **Approval gate:** SQLMap and Hydra each need an explicit yes. **No answer within
  5 minutes means the tool is skipped.** An earlier approval never carries over to the
  next tool, and approvals sent while nothing is waiting are rejected.
- **Local-only dashboard:** the dashboard has no login, so by default it listens on
  `127.0.0.1` only. Nobody else on the network (for example, a client's Wi-Fi during
  an engagement) can watch results or approve offensive phases. `--host` exposes it
  deliberately, and PentoScan prints a warning when you do.
- **Same-origin live feed:** other websites open in your browser can't connect to the
  Socket.IO feed and read scan output.
- **No shell:** every tool is run with an argument list (never `shell=True`), so a
  target string can't inject shell commands. IPs and CIDRs are validated with `ipaddress`.
- **Random session secret** on every run, never hard-coded.

---

## Output files

Everything is saved to `./output/` (or your `--output` path). `.gitignore` keeps these
files out of the repository, because scan results about real targets must never be published.

| File | Contents |
|------|----------|
| `pentest_report_data.json` | Pre-filled report data (see below) |
| `pentest_report_summary.md` | Markdown findings summary |
| `nmap_quick.*`, `nmap_full.*`, `nmap_vuln.*` | Nmap results |
| `nikto.txt`, `gobuster.txt`, `whatweb.txt`, `sslscan.txt`, `http_headers.txt` | Web scan output |
| `sqlmap/` | SQLMap results (only if approved) |
| `theharvester.txt`, `subdomains.txt`, `whois.txt`, `dns.txt` | OSINT output |

### Report handoff

`pentest_report_data.json` follows the field structure of my companion **Pentest
Report Tool** (a React report wizard, coming as a separate repository): `branding`,
`engagement`, `execSummary`, `scopeMethod`, `findings[]` (with severity, CVSS and
remediation), `remediation` and `appendix`. Copy the values across, add screenshot
evidence and generate the client report.

---

## What it detects automatically

- Dangerous or unexpected open ports (FTP, Telnet, SMB, Redis, MongoDB and more)
- CVEs from Nmap vulnerability scripts
- Weak SSL/TLS (SSLv2/3, TLS 1.0/1.1) and self-signed certificates
- Missing HTTP security headers (HSTS, CSP, X-Frame-Options and more)
- Sensitive file exposure (`.env`, `.git`, `phpinfo`, `web.config`, backups)
- Nikto web server findings and directory enumeration results
- SMB null sessions / anonymous access and outdated SSH versions
- Services with known Searchsploit exploits
- SQL injection (SQLMap, gated) and default credentials (Hydra, gated)

## Tools used

| Tool | Install (Kali) | Used for |
|------|----------------|----------|
| nmap | pre-installed | Port scanning, vuln scripts |
| nikto | `apt install nikto` | Web server scanning |
| gobuster + seclists | `apt install gobuster seclists` | Directory enumeration |
| whatweb | `apt install whatweb` | Technology fingerprinting |
| sslscan | `apt install sslscan` | SSL/TLS testing |
| sqlmap | pre-installed | SQL injection (gated) |
| hydra | pre-installed | Credential testing (gated) |
| subfinder | `apt install subfinder` | Subdomain enumeration |
| theHarvester | pre-installed | OSINT |
| searchsploit | `apt install exploitdb` | Exploit lookup |
| curl, whois, dig | pre-installed | Headers, WHOIS, DNS |

Missing tools are detected in Phase 0 and skipped with an install hint, so the scan keeps going.

---

## Methodology guides

`Guides/files/` contains three beginner guides (Markdown + styled HTML):

| Guide | Covers |
|---|---|
| `guide1-report-field-helper` | What to write in every field of a pentest report |
| `guide2-ptes-walkthrough` | The Penetration Testing Execution Standard, phase by phase |
| `guide3-owasp-walkthrough` | The OWASP Web Security Testing Guide in practice |

---

## Architecture

```
pentoscan.py (single file)
├── Flask + Flask-SocketIO   web server + live dashboard (localhost:8888)
├── Background thread        runs the scan without blocking the UI
├── subprocess (arg lists)   runs each security tool, streams its output
├── Phase orchestrator       7 sequential phases (PTES + OWASP WSTG)
├── Finding parsers          per-tool regex parsers → severity-rated findings
├── Approval gate            UI or terminal, per offensive tool, 5-minute timeout = skip
└── Report generator         JSON (report-tool schema) + Markdown summary
```

---

## Authorised use only

PentoScan performs **active scanning and, with approval, offensive testing**
(SQL injection and credential attacks). Only run it against:

- systems you own,
- lab environments (DVWA, Metasploitable, Juice Shop, your own VMs), or
- targets covered by explicit, written, current authorisation with an agreed scope.

Unauthorised access to computer material is a criminal offence under the
**Computer Misuse Act 1990** (UK) and equivalent laws elsewhere. You are responsible
for how you use this tool.

## Known limitations

- **Findings come from regex parsing of tool output.** Treat them as leads and verify
  every one manually before it goes in a client report. False positives happen.
- **The dashboard has no authentication.** That's why it's local-only by default. Only
  use `--host` on a network you trust.
- Phases run **sequentially**, so a full scan of a CIDR range can take a long time.
- Built for **Kali Linux**. Other distributions need the tools installed manually.

## Recent fixes

- Dashboard bound to `127.0.0.1` by default (previously all interfaces), plus a `--host` flag
- Live feed restricted to the dashboard's own origin (previously any website)
- Random session secret per run (previously hard-coded)
- Approval gate: previous answers no longer carry over, so a timeout after an earlier
  approval can't launch Hydra unapproved, and stray or non-boolean approvals are rejected

Tested end to end against a local lab web server (`--skip-offensive`), with
before/after checks on the approval gate, dashboard binding and origin filtering.

---

## How it was built

Designed by Dean Roach. Built with AI-assisted development (Claude Code);
architecture, testing and validation by me.

## License

Released under the [MIT License](LICENSE).

## Author

**Dean Roach** ("Yoshii")
- 💼 LinkedIn: [dean-roach-074a5149](https://linkedin.com/in/dean-roach-074a5149)
- 🐙 GitHub: [@yoshii861](https://github.com/yoshii861)
- 🧠 TryHackMe: [deanjroach84](https://tryhackme.com/p/deanjroach84)

*References: [PTES](http://www.pentest-standard.org) · [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)*
