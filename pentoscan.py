#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════╗
║              PENTOSCAN — Automated Pentest Scanner            ║
║         PTES + OWASP Testing Guide Automation Tool            ║
╚═══════════════════════════════════════════════════════════════╝
Usage:
  python3 pentoscan.py <target>           # Auto-detect URL or IP
  python3 pentoscan.py <target> --port 8888
  python3 pentoscan.py <target> --no-ui   # CLI only, no browser UI
  python3 pentoscan.py <target> --skip-offensive  # Skip SQLMap/Hydra

Requirements (Kali Linux):
  pip3 install flask flask-socketio eventlet
  Tools: nmap, nikto, gobuster, whatweb, sslscan, sqlmap,
         hydra, subfinder, theHarvester, searchsploit, curl
"""

import argparse
import json
import os
import re
import subprocess
import secrets
import sys
import threading
import time
import datetime
import ipaddress
import webbrowser
from pathlib import Path

# ── Dependency check ──────────────────────────────────────────────────────────
try:
    from flask import Flask, render_template_string, jsonify, request
    from flask_socketio import SocketIO, emit
except ImportError:
    print("[!] Missing dependencies. Run:")
    print("    pip3 install flask flask-socketio eventlet")
    sys.exit(1)

# ── Config ────────────────────────────────────────────────────────────────────
VERSION = "1.0.0"
UI_PORT = 8888
OUTPUT_DIR = Path("./output")
OUTPUT_DIR.mkdir(exist_ok=True)

# ── Flask App ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config["SECRET_KEY"] = secrets.token_hex(32)  # random per run, never hard-coded
# Same-origin only (Flask-SocketIO default): other websites cannot read the live scan feed.
socketio = SocketIO(app, async_mode="threading")

# ── Global State ──────────────────────────────────────────────────────────────
scan_state = {
    "target": "",
    "target_type": "",          # "url" | "ip" | "cidr"
    "start_time": "",
    "status": "idle",           # idle | running | paused | complete | error
    "current_phase": "",
    "current_tool": "",
    "phases": [],
    "findings": [],
    "raw_output": [],
    "progress": 0,
    "awaiting_confirmation": False,
    "confirmation_message": "",
    "report_json": {},
}

confirmation_event = threading.Event()
confirmation_response = {"proceed": False}

# ── Target Detection ──────────────────────────────────────────────────────────
def detect_target_type(target: str) -> dict:
    """Auto-detect whether target is URL, IP, or CIDR range."""
    result = {"raw": target, "type": "", "host": "", "url": "", "ip": "", "scheme": "https"}

    # URL detection
    if target.startswith("http://") or target.startswith("https://"):
        result["type"] = "url"
        result["url"] = target
        result["scheme"] = "https" if target.startswith("https") else "http"
        # Extract host
        host = re.sub(r"https?://", "", target).split("/")[0].split(":")[0]
        result["host"] = host
        return result

    # CIDR detection
    try:
        ipaddress.ip_network(target, strict=False)
        if "/" in target:
            result["type"] = "cidr"
        else:
            result["type"] = "ip"
        result["ip"] = target
        result["host"] = target.split("/")[0]
        return result
    except ValueError:
        pass

    # Domain (no scheme)
    if re.match(r"^[a-zA-Z0-9][a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}$", target):
        result["type"] = "url"
        result["url"] = f"https://{target}"
        result["host"] = target
        result["scheme"] = "https"
        return result

    result["type"] = "unknown"
    return result

# ── Emit helpers ──────────────────────────────────────────────────────────────
def emit_update():
    socketio.emit("state_update", scan_state)

def log(message: str, level: str = "info", tool: str = ""):
    """Log a message and emit to UI."""
    entry = {
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "level": level,
        "tool": tool,
        "message": message,
    }
    scan_state["raw_output"].append(entry)
    emit_update()
    prefix = {"info": "[*]", "success": "[+]", "warning": "[!]", "error": "[-]", "find": "[FIND]"}.get(level, "[*]")
    print(f"{prefix} {message}")

def add_finding(title, severity, description, tool, location="", recommendation="", cvss="", owasp=""):
    """Add a finding to the findings list."""
    finding = {
        "id": len(scan_state["findings"]) + 1,
        "title": title,
        "severity": severity,
        "description": description,
        "tool": tool,
        "location": location,
        "recommendation": recommendation,
        "cvss": cvss,
        "owasp": owasp,
        "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
    }
    scan_state["findings"].append(finding)
    log(f"FINDING [{severity}]: {title}", "find", tool)
    emit_update()

def set_phase(name: str, phase_num: int, total: int):
    scan_state["current_phase"] = name
    scan_state["progress"] = int((phase_num / total) * 100)
    log(f"══ PHASE {phase_num}/{total}: {name} ══", "info")
    emit_update()

def set_tool(name: str):
    scan_state["current_tool"] = name
    emit_update()

# ── Command Runner ────────────────────────────────────────────────────────────
def run_cmd(cmd: list, tool_name: str, timeout: int = 300) -> tuple:
    """Run a shell command, stream output to UI, return (stdout, returncode)."""
    set_tool(tool_name)
    log(f"Running: {' '.join(cmd)}", "info", tool_name)

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace"
        )
        output_lines = []
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                output_lines.append(line)
                scan_state["raw_output"].append({
                    "time": datetime.datetime.now().strftime("%H:%M:%S"),
                    "level": "output",
                    "tool": tool_name,
                    "message": line,
                })
                # Emit every 5 lines to avoid flooding
                if len(output_lines) % 5 == 0:
                    emit_update()

        proc.wait(timeout=timeout)
        emit_update()
        return "\n".join(output_lines), proc.returncode

    except FileNotFoundError:
        log(f"{tool_name} not found — skipping. Install with: apt install {tool_name.lower()}", "warning", tool_name)
        return "", -1
    except subprocess.TimeoutExpired:
        proc.kill()
        log(f"{tool_name} timed out after {timeout}s", "warning", tool_name)
        return "", -1
    except Exception as e:
        log(f"{tool_name} error: {e}", "error", tool_name)
        return "", -1

def tool_exists(name: str) -> bool:
    return subprocess.run(["which", name], capture_output=True).returncode == 0

# ── Confirmation Gate ─────────────────────────────────────────────────────────
def request_confirmation(message: str) -> bool:
    """Pause and wait for user confirmation via UI or CLI."""
    # Start every gate from "no": a previous answer must never carry over, and a
    # timeout (no answer within 5 minutes) always means skip.
    confirmation_response["proceed"] = False
    confirmation_event.clear()
    scan_state["awaiting_confirmation"] = True
    scan_state["confirmation_message"] = message
    scan_state["status"] = "paused"
    emit_update()

    log(f"⏸  PAUSED — Confirmation required: {message}", "warning")
    log("   Confirm in browser UI or press ENTER in terminal...", "warning")

    # CLI fallback in a thread
    def cli_input():
        try:
            resp = input(f"\n[?] {message} (y/N): ").strip().lower()
            confirmation_response["proceed"] = resp == "y"
            confirmation_event.set()
        except Exception:
            confirmation_event.set()

    t = threading.Thread(target=cli_input, daemon=True)
    t.start()

    confirmation_event.wait(timeout=300)  # 5 min timeout

    scan_state["awaiting_confirmation"] = False
    scan_state["confirmation_message"] = ""
    scan_state["status"] = "running"
    emit_update()
    return confirmation_response.get("proceed", False)

# ── Phase 0: Pre-flight ───────────────────────────────────────────────────────
def phase_preflight(target_info: dict):
    set_phase("Pre-flight Checks", 0, 7)

    tools_required = ["nmap", "curl", "whatweb", "nikto", "gobuster", "sslscan"]
    tools_offensive = ["sqlmap", "hydra", "searchsploit"]
    tools_osint = ["theHarvester", "subfinder"]

    missing = []
    for t in tools_required + tools_offensive + tools_osint:
        if not tool_exists(t):
            missing.append(t)

    if missing:
        log(f"Missing tools: {', '.join(missing)}", "warning")
        log(f"Install with: sudo apt install {' '.join(missing)}", "warning")
    else:
        log("All tools found.", "success")

    log(f"Target: {target_info['raw']}", "info")
    log(f"Type: {target_info['type'].upper()}", "info")
    log(f"Host: {target_info['host']}", "info")
    log(f"Output directory: {OUTPUT_DIR.absolute()}", "info")

    scan_state["phases"].append({
        "name": "Pre-flight",
        "status": "complete",
        "findings": 0
    })

# ── Phase 1: OSINT / Passive Recon ───────────────────────────────────────────
def phase_osint(target_info: dict):
    set_phase("OSINT & Passive Reconnaissance", 1, 7)
    host = target_info["host"]
    phase_findings_start = len(scan_state["findings"])

    # WHOIS
    log("Running WHOIS lookup...", "info", "whois")
    out, _ = run_cmd(["whois", host], "whois", timeout=30)
    if out:
        save_output("whois.txt", out)
        # Extract registrar, emails
        emails = re.findall(r"[\w\.-]+@[\w\.-]+\.\w+", out)
        if emails:
            log(f"WHOIS emails found: {', '.join(set(emails[:5]))}", "success", "whois")

    # DNS enumeration
    log("Running DNS enumeration...", "info", "dig")
    for record in ["A", "MX", "NS", "TXT", "AAAA"]:
        out, _ = run_cmd(["dig", host, record, "+short"], "dig", timeout=15)
        if out.strip():
            log(f"DNS {record}: {out.strip()[:200]}", "success", "dig")
    save_output("dns.txt", out)

    # Subdomain enumeration (passive)
    if tool_exists("subfinder") and target_info["type"] == "url":
        log("Running subfinder (passive subdomain enumeration)...", "info", "subfinder")
        out, _ = run_cmd(["subfinder", "-d", host, "-silent"], "subfinder", timeout=120)
        if out.strip():
            subdomains = [s.strip() for s in out.strip().split("\n") if s.strip()]
            save_output("subdomains.txt", out)
            log(f"Found {len(subdomains)} subdomains", "success", "subfinder")
            for sub in subdomains[:5]:
                log(f"  Subdomain: {sub}", "success", "subfinder")

    # Certificate transparency
    if target_info["type"] == "url":
        log("Checking certificate transparency logs (crt.sh)...", "info", "crt.sh")
        out, _ = run_cmd(
            ["curl", "-s", f"https://crt.sh/?q=%25.{host}&output=json"],
            "crt.sh", timeout=30
        )
        if out:
            try:
                certs = json.loads(out)
                names = list(set([c.get("name_value", "") for c in certs if c.get("name_value")]))
                save_output("crt_sh.json", out)
                log(f"crt.sh: {len(names)} certificate entries found", "success", "crt.sh")
            except Exception:
                pass

    # theHarvester
    if tool_exists("theHarvester") and target_info["type"] == "url":
        log("Running theHarvester (email/host harvesting)...", "info", "theHarvester")
        out, _ = run_cmd(
            ["theHarvester", "-d", host, "-b", "bing,google", "-l", "100"],
            "theHarvester", timeout=120
        )
        if out:
            save_output("theharvester.txt", out)
            emails = re.findall(r"[\w\.-]+@[\w\.-]+\.\w+", out)
            if emails:
                log(f"Emails harvested: {', '.join(set(emails[:5]))}", "success", "theHarvester")

    scan_state["phases"].append({
        "name": "OSINT & Passive Recon",
        "status": "complete",
        "findings": len(scan_state["findings"]) - phase_findings_start
    })

# ── Phase 2: Active Recon / Port Scanning ─────────────────────────────────────
def phase_active_recon(target_info: dict):
    set_phase("Active Recon & Port Scanning", 2, 7)
    host = target_info["host"]
    phase_findings_start = len(scan_state["findings"])
    open_ports = []

    # Nmap quick scan
    log("Running Nmap quick scan (top 1000 ports)...", "info", "nmap")
    nmap_out_file = str(OUTPUT_DIR / "nmap_quick")
    out, rc = run_cmd(
        ["nmap", "-sV", "-sC", "-O", "--open", "-oA", nmap_out_file, host],
        "nmap", timeout=300
    )
    save_output("nmap_quick.txt", out)

    # Parse open ports from nmap output
    for line in out.split("\n"):
        match = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)", line)
        if match:
            port, proto, service, version = match.groups()
            open_ports.append({
                "port": int(port),
                "proto": proto,
                "service": service,
                "version": version.strip()
            })
            log(f"Open port: {port}/{proto} — {service} {version.strip()}", "success", "nmap")

    # Nmap full port scan (background)
    log("Running Nmap full port scan (all 65535)...", "info", "nmap")
    nmap_full_file = str(OUTPUT_DIR / "nmap_full")
    out2, _ = run_cmd(
        ["nmap", "-p-", "--min-rate", "3000", "--open", "-oA", nmap_full_file, host],
        "nmap-full", timeout=600
    )
    save_output("nmap_full.txt", out2)

    # Check for interesting/dangerous ports
    dangerous_ports = {
        21: ("FTP", "Unencrypted file transfer — check for anonymous access and default credentials"),
        23: ("Telnet", "Unencrypted remote access — should be disabled"),
        25: ("SMTP", "Mail server — check for open relay and user enumeration"),
        445: ("SMB", "Check for EternalBlue (MS17-010), null sessions, and share enumeration"),
        1433: ("MSSQL", "Database exposed — check for default credentials (sa:password)"),
        3306: ("MySQL", "Database exposed — check for remote root access"),
        3389: ("RDP", "Remote Desktop exposed — check for BlueKeep (CVE-2019-0708)"),
        5900: ("VNC", "Remote desktop — check for no authentication or weak passwords"),
        6379: ("Redis", "Often unauthenticated — check for remote code execution"),
        27017: ("MongoDB", "Often unauthenticated — check for exposed databases"),
    }

    for p in open_ports:
        port_num = p["port"]
        if port_num in dangerous_ports:
            service_name, reason = dangerous_ports[port_num]
            add_finding(
                title=f"Potentially Dangerous Port Open: {port_num}/{service_name}",
                severity="Medium",
                description=f"Port {port_num} ({service_name}) is open on {host}. {reason}",
                tool="nmap",
                location=f"{host}:{port_num}",
                recommendation=f"Verify this service is required. {reason}",
                cvss="5.3",
                owasp="A05 — Security Misconfiguration"
            )

    # Nmap vuln scripts
    log("Running Nmap vulnerability scripts...", "info", "nmap-vuln")
    out3, _ = run_cmd(
        ["nmap", "--script", "vuln,default,safe", "-p",
         ",".join([str(p["port"]) for p in open_ports[:20]]) if open_ports else "80,443",
         "-oA", str(OUTPUT_DIR / "nmap_vuln"), host],
        "nmap-vuln", timeout=300
    )
    save_output("nmap_vuln.txt", out3)

    # Parse CVE mentions from vuln scan
    cves = re.findall(r"CVE-\d{4}-\d+", out3)
    if cves:
        for cve in list(set(cves)):
            add_finding(
                title=f"Potential Vulnerability: {cve}",
                severity="High",
                description=f"Nmap vulnerability scan identified a potential match for {cve} on {host}.",
                tool="nmap-vuln",
                location=host,
                recommendation=f"Verify and patch {cve}. Check https://nvd.nist.gov/vuln/detail/{cve}",
                owasp="A06 — Vulnerable & Outdated Components"
            )

    scan_state["phases"].append({
        "name": "Active Recon & Port Scanning",
        "status": "complete",
        "findings": len(scan_state["findings"]) - phase_findings_start,
        "open_ports": open_ports,
    })

    return open_ports

# ── Phase 3: Web Application Scanning ─────────────────────────────────────────
def phase_web_scan(target_info: dict):
    set_phase("Web Application Scanning", 3, 7)
    url = target_info.get("url") or f"http://{target_info['host']}"
    host = target_info["host"]
    phase_findings_start = len(scan_state["findings"])

    # WhatWeb fingerprinting
    log("Running WhatWeb (tech fingerprinting)...", "info", "whatweb")
    out, _ = run_cmd(["whatweb", "--color=never", "-a", "3", url], "whatweb", timeout=60)
    save_output("whatweb.txt", out)

    # Check for interesting tech
    interesting = ["WordPress", "Joomla", "Drupal", "Apache Tomcat", "Jenkins",
                   "phpMyAdmin", "Laravel", "Django", "Ruby on Rails", "ASP.NET"]
    for tech in interesting:
        if tech.lower() in out.lower():
            log(f"Technology detected: {tech}", "success", "whatweb")

    # SSL/TLS check
    if target_info.get("scheme") == "https" or "443" in out:
        log("Running SSLScan...", "info", "sslscan")
        out_ssl, _ = run_cmd(["sslscan", "--no-colour", host], "sslscan", timeout=60)
        save_output("sslscan.txt", out_ssl)

        # Check for weak protocols
        weak_protos = {"SSLv2": "Critical", "SSLv3": "High", "TLSv1.0": "Medium", "TLSv1.1": "Low"}
        for proto, sev in weak_protos.items():
            if f"enabled" in out_ssl and proto in out_ssl:
                add_finding(
                    title=f"Weak Protocol Enabled: {proto}",
                    severity=sev,
                    description=f"{proto} is enabled on {host}. This protocol has known vulnerabilities.",
                    tool="sslscan",
                    location=f"{host}:443",
                    recommendation=f"Disable {proto} in your web server/load balancer configuration. Only TLS 1.2 and 1.3 should be enabled.",
                    cvss="5.9" if sev == "Medium" else "7.4",
                    owasp="A02 — Cryptographic Failures"
                )

        # Check for expired/self-signed certificate
        if "Self-signed" in out_ssl or "self signed" in out_ssl.lower():
            add_finding(
                title="Self-Signed SSL Certificate",
                severity="Medium",
                description="The server is using a self-signed SSL certificate, which browsers will flag as untrusted.",
                tool="sslscan",
                location=f"{host}:443",
                recommendation="Replace with a certificate from a trusted CA (e.g. Let's Encrypt, DigiCert).",
                cvss="5.3",
                owasp="A02 — Cryptographic Failures"
            )

    # HTTP security headers check
    log("Checking HTTP security headers...", "info", "curl")
    out_headers, _ = run_cmd(["curl", "-s", "-I", "--max-time", "15", url], "curl-headers", timeout=30)
    save_output("http_headers.txt", out_headers)

    security_headers = {
        "Strict-Transport-Security": ("Missing HSTS Header", "Medium", "7.4",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        "Content-Security-Policy": ("Missing Content-Security-Policy Header", "Medium", "6.1",
            "Implement a Content-Security-Policy header to prevent XSS and data injection attacks."),
        "X-Frame-Options": ("Missing X-Frame-Options Header", "Low", "4.3",
            "Add: X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking."),
        "X-Content-Type-Options": ("Missing X-Content-Type-Options Header", "Low", "3.7",
            "Add: X-Content-Type-Options: nosniff"),
        "Referrer-Policy": ("Missing Referrer-Policy Header", "Info", "0.0",
            "Add: Referrer-Policy: no-referrer-when-downgrade"),
        "Permissions-Policy": ("Missing Permissions-Policy Header", "Info", "0.0",
            "Add a Permissions-Policy header to control browser feature access."),
    }

    headers_lower = out_headers.lower()
    for header, (title, sev, cvss, rec) in security_headers.items():
        if header.lower() not in headers_lower:
            add_finding(
                title=title,
                severity=sev,
                description=f"The HTTP response does not include the {header} security header.",
                tool="curl",
                location=url,
                recommendation=rec,
                cvss=cvss,
                owasp="A05 — Security Misconfiguration"
            )

    # robots.txt / sitemap check
    log("Checking robots.txt and sitemap.xml...", "info", "curl")
    for path in ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]:
        out_r, _ = run_cmd(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                             "--max-time", "10", f"{url}{path}"], "curl", timeout=15)
        if out_r.strip() == "200":
            log(f"Found: {url}{path}", "success", "curl")

    # Sensitive file exposure check
    log("Checking for sensitive file exposure...", "info", "curl")
    sensitive_paths = [
        ("/.env", "Critical", "Environment file exposed — may contain database passwords and API keys"),
        ("/.git/HEAD", "Critical", "Git repository exposed — source code may be accessible"),
        ("/phpinfo.php", "High", "PHP info page exposed — reveals server configuration"),
        ("/web.config", "High", "IIS configuration file exposed"),
        ("/config.php.bak", "High", "PHP config backup file exposed"),
        ("/admin", "Medium", "Admin panel accessible"),
        ("/administrator", "Medium", "Admin panel accessible"),
        ("/wp-admin", "Medium", "WordPress admin panel accessible"),
        ("/phpmyadmin", "High", "phpMyAdmin accessible — database management exposed"),
        ("/.htaccess", "Medium", "Apache config file accessible"),
        ("/backup.zip", "High", "Backup archive potentially accessible"),
        ("/server-status", "Medium", "Apache server-status page exposed"),
    ]

    for path, sev, desc in sensitive_paths:
        out_code, _ = run_cmd(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--max-time", "8", "-L", f"{url}{path}"],
            "curl-paths", timeout=15
        )
        if out_code.strip() in ["200", "301", "302"]:
            add_finding(
                title=f"Sensitive Path Accessible: {path}",
                severity=sev,
                description=f"{desc}. The path {url}{path} returned HTTP {out_code}.",
                tool="curl",
                location=f"{url}{path}",
                recommendation=f"Restrict access to {path} via web server configuration or remove the file.",
                cvss="9.1" if sev == "Critical" else "7.5" if sev == "High" else "5.3",
                owasp="A05 — Security Misconfiguration"
            )

    # Nikto web server scan
    log("Running Nikto (web server vulnerability scan)...", "info", "nikto")
    out_nikto, _ = run_cmd(
        ["nikto", "-h", url, "-nointeractive", "-maxtime", "120s", "-Format", "txt"],
        "nikto", timeout=180
    )
    save_output("nikto.txt", out_nikto)

    # Parse Nikto findings
    nikto_findings = re.findall(r"\+ (.*)", out_nikto)
    for nf in nikto_findings[:20]:  # Cap at 20
        if any(kw in nf.lower() for kw in ["vulnerab", "outdated", "default", "exposed", "sql", "xss", "inject"]):
            sev = "High" if any(kw in nf.lower() for kw in ["sql", "xss", "inject", "rce"]) else "Medium"
            add_finding(
                title=f"Nikto: {nf[:80]}",
                severity=sev,
                description=f"Nikto identified: {nf}",
                tool="nikto",
                location=url,
                recommendation="Review and address the identified issue per OWASP guidelines.",
                owasp="A05 — Security Misconfiguration"
            )

    # Directory enumeration with Gobuster
    log("Running Gobuster (directory enumeration)...", "info", "gobuster")
    wordlist = "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"
    if not Path(wordlist).exists():
        wordlist = "/usr/share/seclists/Discovery/Web-Content/common.txt"
    if not Path(wordlist).exists():
        log("No wordlist found — skipping Gobuster. Install seclists: apt install seclists", "warning")
    else:
        out_gb, _ = run_cmd(
            ["gobuster", "dir", "-u", url, "-w", wordlist,
             "-x", "php,html,txt,bak,config,env,asp,aspx",
             "-q", "--no-error", "-t", "20"],
            "gobuster", timeout=300
        )
        save_output("gobuster.txt", out_gb)

        # Parse interesting findings
        for line in out_gb.split("\n"):
            if "(Status: 200)" in line or "(Status: 301)" in line:
                path_match = re.match(r"^(/\S+)", line)
                if path_match:
                    found_path = path_match.group(1)
                    log(f"Directory found: {found_path}", "success", "gobuster")

    scan_state["phases"].append({
        "name": "Web Application Scanning",
        "status": "complete",
        "findings": len(scan_state["findings"]) - phase_findings_start,
    })

# ── Phase 4: Vulnerability Analysis ──────────────────────────────────────────
def phase_vuln_analysis(target_info: dict, open_ports: list):
    set_phase("Vulnerability Analysis", 4, 7)
    host = target_info["host"]
    phase_findings_start = len(scan_state["findings"])

    # SMB enumeration
    smb_ports = [p for p in open_ports if p["port"] in [139, 445]]
    if smb_ports:
        log("SMB detected — running enum4linux...", "info", "enum4linux")
        out, _ = run_cmd(["enum4linux", "-a", host], "enum4linux", timeout=120)
        save_output("enum4linux.txt", out)
        if "NULL session" in out or "Anonymous" in out.lower():
            add_finding(
                title="SMB Null Session / Anonymous Access",
                severity="High",
                description="SMB allows null session or anonymous access, which can expose share names, usernames, and domain information.",
                tool="enum4linux",
                location=f"{host}:445",
                recommendation="Disable null sessions: set RestrictAnonymous=2 in Windows registry.",
                cvss="7.5",
                owasp="A01 — Broken Access Control"
            )

    # SSH version check
    ssh_ports = [p for p in open_ports if p["port"] == 22]
    if ssh_ports:
        ssh_ver = ssh_ports[0].get("version", "")
        log(f"SSH detected: {ssh_ver}", "info", "nmap")
        if any(old in ssh_ver for old in ["OpenSSH_5", "OpenSSH_6", "OpenSSH_4"]):
            add_finding(
                title=f"Outdated SSH Version: {ssh_ver}",
                severity="Medium",
                description=f"An outdated SSH version ({ssh_ver}) is running on {host}. Older versions may have known vulnerabilities.",
                tool="nmap",
                location=f"{host}:22",
                recommendation="Update OpenSSH to the latest stable version.",
                cvss="5.9",
                owasp="A06 — Vulnerable & Outdated Components"
            )

    # Searchsploit for discovered services
    if tool_exists("searchsploit"):
        log("Running Searchsploit against detected services...", "info", "searchsploit")
        for port_info in open_ports[:10]:
            if port_info.get("version") and len(port_info["version"]) > 3:
                service_str = f"{port_info['service']} {port_info['version']}"
                out_ss, _ = run_cmd(
                    ["searchsploit", "--colour", service_str],
                    "searchsploit", timeout=30
                )
                if out_ss and "No Results" not in out_ss and "Exploits: No Results" not in out_ss:
                    save_output(f"searchsploit_{port_info['port']}.txt", out_ss)
                    exploit_count = len([l for l in out_ss.split("\n") if "|" in l and "Title" not in l])
                    if exploit_count > 0:
                        add_finding(
                            title=f"Known Exploits for {service_str}",
                            severity="High",
                            description=f"Searchsploit found {exploit_count} potential exploit(s) for {service_str} on port {port_info['port']}.",
                            tool="searchsploit",
                            location=f"{host}:{port_info['port']}",
                            recommendation=f"Patch or update {port_info['service']} to the latest version immediately.",
                            cvss="8.1",
                            owasp="A06 — Vulnerable & Outdated Components"
                        )

    scan_state["phases"].append({
        "name": "Vulnerability Analysis",
        "status": "complete",
        "findings": len(scan_state["findings"]) - phase_findings_start,
    })

# ── Phase 5: Offensive Testing (Gated) ───────────────────────────────────────
def phase_offensive(target_info: dict, skip_offensive: bool = False):
    set_phase("Offensive Testing (Gated)", 5, 7)
    url = target_info.get("url") or f"http://{target_info['host']}"
    host = target_info["host"]
    phase_findings_start = len(scan_state["findings"])

    if skip_offensive:
        log("Offensive phase skipped (--skip-offensive flag set)", "warning")
        scan_state["phases"].append({"name": "Offensive Testing", "status": "skipped", "findings": 0})
        return

    # SQLMap gate
    proceed_sql = request_confirmation(
        "⚠️  OFFENSIVE TOOL: Run SQLMap (automated SQL injection testing)? "
        "Only proceed if you have written authorisation."
    )

    if proceed_sql:
        log("Running SQLMap — testing for SQL injection...", "info", "sqlmap")
        # Test the main URL and common parameters
        out_sql, _ = run_cmd(
            ["sqlmap", "-u", url, "--batch", "--level=2", "--risk=1",
             "--output-dir", str(OUTPUT_DIR / "sqlmap"),
             "--forms", "--crawl=2", "--timeout=10"],
            "sqlmap", timeout=300
        )
        save_output("sqlmap.txt", out_sql)

        if "sqlmap identified the following injection point" in out_sql.lower():
            injections = re.findall(r"Parameter: (.+?) \(", out_sql)
            for inj in injections:
                add_finding(
                    title=f"SQL Injection: {inj}",
                    severity="Critical",
                    description=f"SQLMap confirmed SQL injection in parameter '{inj}' at {url}.",
                    tool="sqlmap",
                    location=url,
                    recommendation="Use parameterised queries / prepared statements. Never concatenate user input into SQL queries.",
                    cvss="9.8",
                    owasp="A03 — Injection"
                )
        elif "not injectable" in out_sql.lower() or "tested" in out_sql.lower():
            log("SQLMap: No SQL injection found at tested endpoints", "success", "sqlmap")
    else:
        log("SQLMap skipped by user", "warning")

    # Hydra gate
    open_login_services = []
    for phase in scan_state["phases"]:
        if "open_ports" in phase:
            for p in phase["open_ports"]:
                if p["port"] in [22, 21, 23, 3306, 5432, 3389]:
                    open_login_services.append(p)

    if open_login_services:
        proceed_hydra = request_confirmation(
            f"⚠️  OFFENSIVE TOOL: Run Hydra (default credential testing) on "
            f"{len(open_login_services)} detected login service(s)? "
            "Only proceed if authorised."
        )

        if proceed_hydra:
            log("Running Hydra (default credential test)...", "info", "hydra")
            for svc in open_login_services[:3]:  # Cap at 3 services
                service_map = {22: "ssh", 21: "ftp", 23: "telnet",
                               3306: "mysql", 5432: "postgres", 3389: "rdp"}
                svc_name = service_map.get(svc["port"], "ssh")

                # Use a minimal default credentials list
                default_creds = "/usr/share/seclists/Passwords/Default-Credentials/default-passwords.txt"
                if not Path(default_creds).exists():
                    default_creds = "/usr/share/wordlists/fasttrack.txt"

                if Path(default_creds).exists():
                    out_hy, _ = run_cmd(
                        ["hydra", "-C", default_creds, "-t", "4",
                         "-f", "-w", "3", svc_name, host],
                        "hydra", timeout=120
                    )
                    save_output(f"hydra_{svc['port']}.txt", out_hy)

                    if "login:" in out_hy and "password:" in out_hy:
                        creds = re.findall(r"login: (\S+)\s+password: (\S+)", out_hy)
                        for user, passwd in creds:
                            add_finding(
                                title=f"Default Credentials on {svc_name.upper()} Port {svc['port']}",
                                severity="Critical",
                                description=f"Hydra found valid credentials: {user}:{passwd} on {svc_name} ({host}:{svc['port']}).",
                                tool="hydra",
                                location=f"{host}:{svc['port']}",
                                recommendation="Change all default credentials immediately. Implement account lockout after 5 failed attempts.",
                                cvss="9.8",
                                owasp="A07 — Identification and Authentication Failures"
                            )
        else:
            log("Hydra skipped by user", "warning")

    scan_state["phases"].append({
        "name": "Offensive Testing",
        "status": "complete",
        "findings": len(scan_state["findings"]) - phase_findings_start,
    })

# ── Phase 6: Post-Scan Analysis & Report Generation ──────────────────────────
def phase_report(target_info: dict, engagement_name: str):
    set_phase("Report Generation", 6, 7)

    now = datetime.datetime.now()
    findings = scan_state["findings"]

    # Severity counts
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1

    # Overall risk
    if counts["Critical"] > 0:
        overall_risk = "Critical"
    elif counts["High"] > 0:
        overall_risk = "High"
    elif counts["Medium"] > 0:
        overall_risk = "Medium"
    elif counts["Low"] > 0:
        overall_risk = "Low"
    else:
        overall_risk = "Informational"

    # Build report JSON (maps to report tool fields)
    report_json = {
        "_meta": {
            "generated_by": "PentoScan v1.0",
            "generated_at": now.isoformat(),
            "target": target_info["raw"],
            "target_type": target_info["type"],
        },

        # Step 1 — Branding
        "branding": {
            "firmName": "",
            "clientName": engagement_name,
            "accentColor": "#00C2FF",
        },

        # Step 2 — Engagement
        "engagement": {
            "reportTitle": f"Automated Penetration Test — {target_info['raw']}",
            "reportId": f"AUTO-{now.strftime('%Y%m%d-%H%M')}",
            "date": now.strftime("%Y-%m-%d"),
            "testType": "Black Box",
            "startDate": now.strftime("%Y-%m-%d"),
            "endDate": now.strftime("%Y-%m-%d"),
            "lead": "",
            "team": "",
            "classification": "CONFIDENTIAL",
            "version": "1.0",
        },

        # Step 3 — Executive Summary
        "execSummary": {
            "overview": (
                f"An automated penetration test was conducted against {target_info['raw']} "
                f"on {now.strftime('%d %B %Y')} using PentoScan v{VERSION}. "
                f"The assessment followed PTES and OWASP Testing Guide v4.2 frameworks. "
                f"A total of {len(findings)} findings were identified across "
                f"{counts['Critical']} Critical, {counts['High']} High, "
                f"{counts['Medium']} Medium, {counts['Low']} Low, and {counts['Info']} Informational severity levels."
            ),
            "keyFindings": "\n".join([
                f"[{f['severity']}] {f['title']} — {f['location']}"
                for f in sorted(findings, key=lambda x: ["Critical","High","Medium","Low","Info"].index(x.get("severity","Info")))[:10]
            ]),
            "overallRisk": overall_risk,
            "recommendations": "\n".join([
                f"{i+1}. {f['title']}: {f['recommendation'][:100]}..."
                for i, f in enumerate(
                    sorted(findings, key=lambda x: ["Critical","High","Medium","Low","Info"].index(x.get("severity","Info")))[:5]
                )
            ]),
        },

        # Step 4 — Scope & Methodology
        "scopeMethod": {
            "scope": target_info["raw"],
            "outOfScope": "Any systems not explicitly listed above.",
            "methodology": (
                "Testing was conducted in accordance with the Penetration Testing Execution Standard (PTES) "
                "and the OWASP Testing Guide v4.2. Phases: OSINT/Passive Recon, Active Recon, "
                "Web Application Scanning, Vulnerability Analysis, Offensive Testing (gated)."
            ),
            "tools": (
                "PentoScan v1.0, Nmap 7.x, Nikto, Gobuster, WhatWeb, SSLScan, "
                "theHarvester, Subfinder, SQLMap, Hydra, Searchsploit, Curl"
            ),
            "limitations": (
                "This was an automated scan. Manual testing may identify additional vulnerabilities. "
                "Results should be reviewed and verified by a qualified penetration tester before delivery."
            ),
        },

        # Step 5 — Findings
        "findings": [
            {
                "title": f["title"],
                "severity": f["severity"],
                "cvssScore": f.get("cvss", ""),
                "cvssVector": "",
                "affectedHost": f.get("location", target_info["raw"]),
                "description": f["description"],
                "impact": "",
                "evidence": f"Discovered by: {f['tool']}. Timestamp: {f['timestamp']}",
                "recommendation": f.get("recommendation", ""),
                "imagePlaceholder": True,
            }
            for f in sorted(findings, key=lambda x: ["Critical","High","Medium","Low","Info"].index(x.get("severity","Info")))
        ],

        # Step 6 — Remediation
        "remediation": {
            "priorityActions": "\n".join([
                f"[{f['severity']}] {f['title']}: {f['recommendation'][:120]}"
                for f in sorted(findings, key=lambda x: ["Critical","High","Medium","Low","Info"].index(x.get("severity","Info")))[:10]
            ]),
            "timeline": (
                "Critical  → Immediate (0–72 hours)\n"
                "High      → Within 14–30 days\n"
                "Medium    → Within 60–90 days\n"
                "Low       → Next release cycle"
            ),
            "retestNotes": (
                "A retest is recommended within 30 days of remediation for all Critical and High findings. "
                "Provide a remediation summary to the testing team before the retest engagement."
            ),
        },

        # Step 7 — Appendix
        "appendix": {
            "glossary": (
                "CVE — Common Vulnerabilities and Exposures\n"
                "CVSS — Common Vulnerability Scoring System (0.0–10.0)\n"
                "OWASP — Open Web Application Security Project\n"
                "PTES — Penetration Testing Execution Standard\n"
                "RCE — Remote Code Execution\n"
                "SQLi — SQL Injection\n"
                "XSS — Cross-Site Scripting\n"
                "IDOR — Insecure Direct Object Reference\n"
                "SSRF — Server-Side Request Forgery"
            ),
            "references": "\n".join(list(set([
                f.get("owasp", "") for f in findings if f.get("owasp")
            ]))),
            "toolVersions": "PentoScan v1.0 — Automated scan suite",
            "additionalNotes": (
                "This report was generated automatically. All findings should be manually "
                "verified by a qualified penetration tester before client delivery. "
                "False positives may be present."
            ),
        },

        # Summary stats
        "summary": {
            "total_findings": len(findings),
            "by_severity": counts,
            "overall_risk": overall_risk,
            "target": target_info["raw"],
            "scan_duration_seconds": int((now - datetime.datetime.fromisoformat(scan_state["start_time"])).total_seconds()),
        }
    }

    scan_state["report_json"] = report_json

    # Save JSON
    json_path = OUTPUT_DIR / "pentest_report_data.json"
    with open(json_path, "w") as f:
        json.dump(report_json, f, indent=2)
    log(f"Report JSON saved: {json_path}", "success")

    # Save Markdown summary
    md_path = OUTPUT_DIR / "pentest_report_summary.md"
    md = generate_markdown_report(report_json, findings, target_info)
    with open(md_path, "w") as f:
        f.write(md)
    log(f"Markdown report saved: {md_path}", "success")

    scan_state["phases"].append({
        "name": "Report Generation",
        "status": "complete",
        "findings": 0,
    })

    log(f"✅ Scan complete. {len(findings)} findings. Overall risk: {overall_risk}", "success")
    scan_state["status"] = "complete"
    scan_state["progress"] = 100
    emit_update()

# ── Markdown Report Generator ─────────────────────────────────────────────────
def generate_markdown_report(report: dict, findings: list, target_info: dict) -> str:
    now = datetime.datetime.now().strftime("%d %B %Y %H:%M")
    counts = report["summary"]["by_severity"]

    lines = [
        f"# Automated Penetration Test Report",
        f"**Target:** {target_info['raw']}  ",
        f"**Date:** {now}  ",
        f"**Overall Risk:** {report['summary']['overall_risk']}  ",
        f"**Total Findings:** {report['summary']['total_findings']}",
        f"",
        f"---",
        f"",
        f"## Severity Summary",
        f"| Severity | Count |",
        f"|----------|-------|",
    ]
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")

    lines += ["", "---", "", "## Findings", ""]

    sorted_findings = sorted(
        findings,
        key=lambda x: ["Critical","High","Medium","Low","Info"].index(x.get("severity","Info"))
    )

    for i, f in enumerate(sorted_findings, 1):
        lines += [
            f"### FINDING-{str(i).zfill(3)}: {f['title']}",
            f"**Severity:** {f['severity']}  ",
            f"**CVSS:** {f.get('cvss', 'N/A')}  ",
            f"**Location:** {f.get('location', 'N/A')}  ",
            f"**OWASP:** {f.get('owasp', 'N/A')}  ",
            f"",
            f"**Description:** {f['description']}",
            f"",
            f"**Recommendation:** {f.get('recommendation', 'N/A')}",
            f"",
            f"> 📸 *Screenshot placeholder — insert evidence image here*",
            f"",
            f"---",
            f"",
        ]

    lines += [
        "## Remediation Timeline",
        "",
        "| Severity | Timeframe |",
        "|----------|-----------|",
        "| Critical | Immediate (0–72 hours) |",
        "| High     | 14–30 days |",
        "| Medium   | 60–90 days |",
        "| Low      | Next release cycle |",
        "",
        "---",
        "",
        "*Generated by PentoScan v1.0 — Verify all findings manually before delivery.*",
    ]

    return "\n".join(lines)

# ── Helper ─────────────────────────────────────────────────────────────────────
def save_output(filename: str, content: str):
    path = OUTPUT_DIR / filename
    with open(path, "w", errors="replace") as f:
        f.write(content)

# ── Main Scan Orchestrator ─────────────────────────────────────────────────────
def run_scan(target: str, skip_offensive: bool = False):
    scan_state["status"] = "running"
    scan_state["start_time"] = datetime.datetime.now().isoformat()
    scan_state["target"] = target
    scan_state["raw_output"] = []
    scan_state["findings"] = []
    scan_state["phases"] = []
    scan_state["report_json"] = {}

    target_info = detect_target_type(target)
    scan_state["target_type"] = target_info["type"]

    if target_info["type"] == "unknown":
        log(f"Could not determine target type for: {target}", "error")
        scan_state["status"] = "error"
        return

    emit_update()
    log(f"PentoScan v{VERSION} — Starting scan of {target}", "info")

    try:
        phase_preflight(target_info)
        phase_osint(target_info)
        open_ports = phase_active_recon(target_info)

        if target_info["type"] in ["url"]:
            phase_web_scan(target_info)

        phase_vuln_analysis(target_info, open_ports)
        phase_offensive(target_info, skip_offensive)
        phase_report(target_info, target)

    except Exception as e:
        log(f"Scan error: {e}", "error")
        scan_state["status"] = "error"
        emit_update()
        raise

# ── Flask Routes ──────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template_string(UI_HTML)

@app.route("/api/state")
def api_state():
    return jsonify(scan_state)

@app.route("/api/report")
def api_report():
    return jsonify(scan_state.get("report_json", {}))

@app.route("/api/confirm", methods=["POST"])
def api_confirm():
    # Only accept an answer while a gate is actually waiting, and only a literal true.
    if not scan_state.get("awaiting_confirmation"):
        return jsonify({"ok": False, "error": "no confirmation pending"}), 409
    data = request.get_json(silent=True) or {}
    confirmation_response["proceed"] = data.get("proceed") is True
    confirmation_event.set()
    return jsonify({"ok": True})

@socketio.on("connect")
def on_connect():
    emit("state_update", scan_state)

# ── UI HTML ───────────────────────────────────────────────────────────────────
UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PentoScan — Live Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.7.2/socket.io.min.js"></script>
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=JetBrains+Mono:wght@400;500;700&family=Inter:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
:root {
  --accent: #00C2FF;
  --red: #FF2D55;
  --green: #00FF88;
  --yellow: #FFB800;
  --orange: #FF6B2B;
  --bg: #060A0E;
  --surface: #0C1520;
  --surface2: #111E2E;
  --border: #1A2D40;
  --text: #B8CDD8;
  --text-dim: #3D5468;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: var(--bg); color: var(--text); font-family: 'Inter', sans-serif; font-size: 13px; height: 100vh; display: flex; flex-direction: column; overflow: hidden; }

/* Header */
header {
  background: #080E14;
  border-bottom: 1px solid var(--border);
  padding: 0 24px;
  height: 52px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
}
.logo { font-family: 'Syne', sans-serif; font-weight: 800; font-size: 18px; color: #fff; letter-spacing: 0.05em; }
.logo span { color: var(--accent); }
.header-meta { font-family: 'JetBrains Mono', monospace; font-size: 10px; color: var(--text-dim); letter-spacing: 0.08em; display: flex; gap: 24px; align-items: center; }
.status-badge { display: flex; align-items: center; gap: 6px; }
.status-dot { width: 8px; height: 8px; border-radius: 50%; }
.status-dot.idle { background: var(--text-dim); }
.status-dot.running { background: var(--accent); box-shadow: 0 0 8px var(--accent); animation: pulse 1s infinite; }
.status-dot.paused { background: var(--yellow); box-shadow: 0 0 8px var(--yellow); }
.status-dot.complete { background: var(--green); box-shadow: 0 0 8px var(--green); }
.status-dot.error { background: var(--red); }
@keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }

/* Layout */
.main { display: grid; grid-template-columns: 280px 1fr 320px; flex: 1; overflow: hidden; }

/* Left panel */
.left-panel { border-right: 1px solid var(--border); display: flex; flex-direction: column; overflow: hidden; }
.panel-header { padding: 14px 16px; border-bottom: 1px solid var(--border); background: var(--surface); font-family: 'JetBrains Mono', monospace; font-size: 10px; color: var(--text-dim); letter-spacing: 0.12em; text-transform: uppercase; display: flex; justify-content: space-between; align-items: center; }
.panel-header-count { color: var(--accent); font-weight: 700; }

/* Phases */
.phases { padding: 12px; flex-shrink: 0; }
.phase-item { display: flex; align-items: center; gap: 10px; padding: 8px 10px; border-radius: 6px; margin-bottom: 4px; transition: background 0.2s; }
.phase-item.active { background: var(--accent)15; border: 1px solid var(--accent)30; }
.phase-item.complete { opacity: 0.7; }
.phase-item.skipped { opacity: 0.4; }
.phase-icon { width: 20px; height: 20px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 9px; flex-shrink: 0; }
.phase-icon.pending { background: var(--surface2); border: 1px solid var(--border); color: var(--text-dim); }
.phase-icon.active { background: var(--accent)20; border: 1px solid var(--accent); color: var(--accent); animation: pulse 1s infinite; }
.phase-icon.complete { background: var(--green)20; border: 1px solid var(--green); color: var(--green); }
.phase-icon.skipped { background: var(--text-dim)20; border: 1px solid var(--text-dim); color: var(--text-dim); }
.phase-name { font-size: 11px; color: var(--text); font-family: 'Inter', sans-serif; }
.phase-finds { margin-left: auto; font-family: 'JetBrains Mono', monospace; font-size: 10px; color: var(--text-dim); }

/* Severity Summary */
.sev-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; padding: 12px; }
.sev-card { background: var(--surface); border-radius: 6px; padding: 10px 12px; border: 1px solid var(--border); }
.sev-card.critical { border-color: #FF2D5540; background: #FF2D5508; }
.sev-card.high { border-color: #FF6B2B40; background: #FF6B2B08; }
.sev-card.medium { border-color: #FFB80040; background: #FFB80008; }
.sev-card.low { border-color: #00C2FF40; background: #00C2FF08; }
.sev-card.info { border-color: #8B9BB440; background: #8B9BB408; }
.sev-num { font-family: 'Syne', sans-serif; font-weight: 800; font-size: 28px; line-height: 1; }
.sev-card.critical .sev-num { color: #FF2D55; }
.sev-card.high .sev-num { color: #FF6B2B; }
.sev-card.medium .sev-num { color: #FFB800; }
.sev-card.low .sev-num { color: #00C2FF; }
.sev-card.info .sev-num { color: #8B9BB4; }
.sev-label { font-family: 'JetBrains Mono', monospace; font-size: 9px; letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-dim); margin-top: 3px; }

/* Progress bar */
.progress-bar-wrap { padding: 12px; border-top: 1px solid var(--border); }
.progress-label { font-family: 'JetBrains Mono', monospace; font-size: 10px; color: var(--text-dim); margin-bottom: 6px; display: flex; justify-content: space-between; }
.progress-bar { height: 4px; background: var(--surface2); border-radius: 2px; overflow: hidden; }
.progress-fill { height: 100%; background: var(--accent); border-radius: 2px; transition: width 0.5s ease; }

/* Centre panel — terminal */
.centre-panel { display: flex; flex-direction: column; overflow: hidden; }
.tool-bar { padding: 8px 16px; border-bottom: 1px solid var(--border); background: var(--surface); display: flex; align-items: center; gap: 12px; flex-shrink: 0; }
.tool-name { font-family: 'JetBrains Mono', monospace; font-size: 11px; color: var(--accent); }
.tool-label { font-family: 'JetBrains Mono', monospace; font-size: 9px; color: var(--text-dim); letter-spacing: 0.1em; text-transform: uppercase; }

.terminal { flex: 1; overflow-y: auto; padding: 12px 16px; font-family: 'JetBrains Mono', monospace; font-size: 11px; line-height: 1.6; background: var(--bg); }
.log-line { padding: 1px 0; display: flex; gap: 8px; }
.log-time { color: var(--text-dim); flex-shrink: 0; width: 56px; }
.log-tool { color: var(--accent); flex-shrink: 0; min-width: 80px; font-size: 10px; }
.log-msg { color: #7A9BB0; word-break: break-all; }
.log-line.success .log-msg { color: var(--green); }
.log-line.find .log-msg { color: var(--yellow); font-weight: 700; }
.log-line.error .log-msg { color: var(--red); }
.log-line.warning .log-msg { color: var(--orange); }
.log-line.info .log-msg { color: #7A9BB0; }
.log-line.output .log-msg { color: #3D5468; }

/* Confirmation overlay */
.confirm-overlay { position: fixed; inset: 0; background: rgba(0,0,0,0.8); display: flex; align-items: center; justify-content: center; z-index: 100; backdrop-filter: blur(4px); }
.confirm-box { background: var(--surface); border: 2px solid var(--yellow); border-radius: 12px; padding: 32px; max-width: 480px; width: 90%; }
.confirm-title { font-family: 'Syne', sans-serif; font-weight: 800; font-size: 18px; color: var(--yellow); margin-bottom: 12px; }
.confirm-msg { color: var(--text); font-size: 13px; line-height: 1.6; margin-bottom: 24px; }
.confirm-btns { display: flex; gap: 12px; }
.btn { border: none; border-radius: 6px; padding: 10px 24px; font-family: 'Syne', sans-serif; font-weight: 700; font-size: 13px; cursor: pointer; letter-spacing: 0.05em; }
.btn-proceed { background: var(--yellow); color: #000; }
.btn-skip { background: transparent; border: 1px solid var(--border); color: var(--text); }

/* Right panel — findings */
.right-panel { border-left: 1px solid var(--border); display: flex; flex-direction: column; overflow: hidden; }
.findings-list { flex: 1; overflow-y: auto; padding: 8px; }
.finding-card { background: var(--surface); border-radius: 6px; padding: 10px 12px; margin-bottom: 6px; border-left: 3px solid var(--border); cursor: pointer; transition: background 0.15s; }
.finding-card:hover { background: var(--surface2); }
.finding-card.Critical { border-color: #FF2D55; }
.finding-card.High { border-color: #FF6B2B; }
.finding-card.Medium { border-color: #FFB800; }
.finding-card.Low { border-color: #00C2FF; }
.finding-card.Info { border-color: #8B9BB4; }
.finding-title { font-size: 11px; font-weight: 600; color: #fff; margin-bottom: 4px; line-height: 1.3; }
.finding-meta { display: flex; gap: 8px; align-items: center; }
.finding-sev { font-family: 'JetBrains Mono', monospace; font-size: 9px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; }
.finding-sev.Critical { color: #FF2D55; }
.finding-sev.High { color: #FF6B2B; }
.finding-sev.Medium { color: #FFB800; }
.finding-sev.Low { color: #00C2FF; }
.finding-sev.Info { color: #8B9BB4; }
.finding-tool { font-family: 'JetBrains Mono', monospace; font-size: 9px; color: var(--text-dim); }
.finding-loc { font-family: 'JetBrains Mono', monospace; font-size: 9px; color: var(--text-dim); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 200px; }

/* Download bar */
.download-bar { padding: 10px 12px; border-top: 1px solid var(--border); display: flex; gap: 8px; }
.dl-btn { flex: 1; background: var(--surface2); border: 1px solid var(--border); color: var(--accent); font-family: 'JetBrains Mono', monospace; font-size: 10px; letter-spacing: 0.08em; padding: 8px; border-radius: 5px; cursor: pointer; text-align: center; transition: background 0.15s; }
.dl-btn:hover { background: var(--accent)20; }
.dl-btn.primary { background: var(--accent); color: #000; font-weight: 700; }
.dl-btn.primary:hover { opacity: 0.9; }

/* Scrollbar */
::-webkit-scrollbar { width: 4px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 2px; }
</style>
</head>
<body>

<header>
  <div class="logo"><span>◈</span> PENTOSCAN</div>
  <div class="header-meta">
    <div id="target-display" style="color: var(--accent)"></div>
    <div class="status-badge">
      <div class="status-dot idle" id="status-dot"></div>
      <span id="status-text" style="text-transform:uppercase;letter-spacing:0.1em">IDLE</span>
    </div>
    <div id="timer-display">00:00</div>
  </div>
</header>

<div class="main">

  <!-- Left: Phases + severity -->
  <div class="left-panel">
    <div class="panel-header">Scan Phases <span class="panel-header-count" id="phase-count">0/7</span></div>
    <div class="phases" id="phases-container">
      <!-- Populated by JS -->
    </div>
    <div class="panel-header" style="margin-top:8px">Findings by Severity</div>
    <div class="sev-grid">
      <div class="sev-card critical"><div class="sev-num" id="count-Critical">0</div><div class="sev-label">Critical</div></div>
      <div class="sev-card high"><div class="sev-num" id="count-High">0</div><div class="sev-label">High</div></div>
      <div class="sev-card medium"><div class="sev-num" id="count-Medium">0</div><div class="sev-label">Medium</div></div>
      <div class="sev-card low"><div class="sev-num" id="count-Low">0</div><div class="sev-label">Low</div></div>
      <div class="sev-card info" style="grid-column:1/-1"><div class="sev-num" id="count-Info">0</div><div class="sev-label">Informational</div></div>
    </div>
    <div class="progress-bar-wrap">
      <div class="progress-label">
        <span id="progress-phase">Waiting...</span>
        <span id="progress-pct">0%</span>
      </div>
      <div class="progress-bar"><div class="progress-fill" id="progress-fill" style="width:0%"></div></div>
    </div>
  </div>

  <!-- Centre: Terminal output -->
  <div class="centre-panel">
    <div class="tool-bar">
      <span class="tool-label">Active Tool:</span>
      <span class="tool-name" id="current-tool">—</span>
    </div>
    <div class="terminal" id="terminal"></div>
  </div>

  <!-- Right: Findings -->
  <div class="right-panel">
    <div class="panel-header">Findings <span class="panel-header-count" id="findings-count">0</span></div>
    <div class="findings-list" id="findings-list"></div>
    <div class="download-bar">
      <div class="dl-btn" onclick="downloadJSON()">⬇ JSON</div>
      <div class="dl-btn" onclick="downloadMD()">⬇ MD</div>
      <div class="dl-btn primary" onclick="openReportTool()">Open Report Tool →</div>
    </div>
  </div>

</div>

<!-- Confirmation overlay -->
<div class="confirm-overlay" id="confirm-overlay" style="display:none">
  <div class="confirm-box">
    <div class="confirm-title">⚠ Offensive Tool Confirmation</div>
    <div class="confirm-msg" id="confirm-msg"></div>
    <div class="confirm-btns">
      <button class="btn btn-proceed" onclick="sendConfirm(true)">✓ Proceed</button>
      <button class="btn btn-skip" onclick="sendConfirm(false)">✗ Skip This Tool</button>
    </div>
  </div>
</div>

<script>
const socket = io();
let state = {};
let startTime = null;
let timerInterval = null;
let lastLogCount = 0;
const phaseNames = ["Pre-flight","OSINT & Passive Recon","Active Recon & Port Scanning","Web Application Scanning","Vulnerability Analysis","Offensive Testing","Report Generation"];

socket.on("state_update", (data) => {
  state = data;
  render(data);
});

function render(s) {
  // Header
  document.getElementById("target-display").textContent = s.target || "—";
  const dot = document.getElementById("status-dot");
  dot.className = "status-dot " + (s.status || "idle");
  document.getElementById("status-text").textContent = s.status || "IDLE";

  // Timer
  if (s.status === "running" && !startTime) {
    startTime = Date.now();
    timerInterval = setInterval(updateTimer, 1000);
  }
  if (s.status === "complete" || s.status === "error") {
    clearInterval(timerInterval);
  }

  // Progress
  document.getElementById("progress-fill").style.width = (s.progress || 0) + "%";
  document.getElementById("progress-pct").textContent = (s.progress || 0) + "%";
  document.getElementById("progress-phase").textContent = s.current_phase || "Waiting...";

  // Current tool
  document.getElementById("current-tool").textContent = s.current_tool || "—";

  // Severity counts
  const sevs = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  (s.findings || []).forEach(f => { sevs[f.severity] = (sevs[f.severity] || 0) + 1; });
  Object.entries(sevs).forEach(([sev, count]) => {
    const el = document.getElementById("count-" + sev);
    if (el) el.textContent = count;
  });

  // Phases
  const pc = document.getElementById("phases-container");
  pc.innerHTML = phaseNames.map((name, i) => {
    const phaseData = (s.phases || []).find(p => p.name.includes(name.split(" ")[0]));
    const isCurrent = s.current_phase && s.current_phase.includes(name.split(" ")[0]);
    let iconClass = "pending", iconChar = String(i + 1).padStart(2, "0");
    if (phaseData?.status === "complete") { iconClass = "complete"; iconChar = "✓"; }
    else if (phaseData?.status === "skipped") { iconClass = "skipped"; iconChar = "—"; }
    else if (isCurrent) { iconClass = "active"; iconChar = "▶"; }
    const cardClass = phaseData?.status === "complete" ? "complete" : isCurrent ? "active" : phaseData?.status === "skipped" ? "skipped" : "";
    const findsStr = phaseData?.findings ? `+${phaseData.findings}` : "";
    return `<div class="phase-item ${cardClass}">
      <div class="phase-icon ${iconClass}">${iconChar}</div>
      <div class="phase-name">${name}</div>
      ${findsStr ? `<div class="phase-finds">${findsStr}</div>` : ""}
    </div>`;
  }).join("");
  document.getElementById("phase-count").textContent = `${(s.phases||[]).length}/7`;

  // Terminal — only append new lines
  const terminal = document.getElementById("terminal");
  const logs = s.raw_output || [];
  if (logs.length > lastLogCount) {
    const newLogs = logs.slice(lastLogCount);
    newLogs.forEach(entry => {
      const line = document.createElement("div");
      line.className = "log-line " + (entry.level || "info");
      line.innerHTML = `<span class="log-time">${entry.time || ""}</span><span class="log-tool">${entry.tool || ""}</span><span class="log-msg">${escHtml(entry.message || "")}</span>`;
      terminal.appendChild(line);
    });
    lastLogCount = logs.length;
    terminal.scrollTop = terminal.scrollHeight;
  }

  // Findings
  const fl = document.getElementById("findings-list");
  const fc = document.getElementById("findings-count");
  fc.textContent = (s.findings || []).length;
  fl.innerHTML = (s.findings || []).map(f => `
    <div class="finding-card ${f.severity}" title="${escHtml(f.description)}">
      <div class="finding-title">${escHtml(f.title)}</div>
      <div class="finding-meta">
        <span class="finding-sev ${f.severity}">${f.severity}</span>
        <span class="finding-tool">${escHtml(f.tool || "")}</span>
      </div>
      <div class="finding-loc">${escHtml(f.location || "")}</div>
    </div>
  `).join("");

  // Confirmation overlay
  const overlay = document.getElementById("confirm-overlay");
  if (s.awaiting_confirmation) {
    overlay.style.display = "flex";
    document.getElementById("confirm-msg").textContent = s.confirmation_message || "";
  } else {
    overlay.style.display = "none";
  }
}

function sendConfirm(proceed) {
  fetch("/api/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proceed })
  });
  document.getElementById("confirm-overlay").style.display = "none";
}

function updateTimer() {
  if (!startTime) return;
  const elapsed = Math.floor((Date.now() - startTime) / 1000);
  const m = String(Math.floor(elapsed / 60)).padStart(2, "0");
  const s = String(elapsed % 60).padStart(2, "0");
  document.getElementById("timer-display").textContent = `${m}:${s}`;
}

function downloadJSON() {
  fetch("/api/report").then(r => r.json()).then(data => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
    a.download = "pentest_report_data.json"; a.click();
  });
}

function downloadMD() {
  alert("Markdown report saved to output/pentest_report_summary.md in your scan directory.");
}

function openReportTool() {
  alert("Load the pentest_report_data.json into your Report Tool's import feature, or manually copy values from the JSON into each field.");
}

function escHtml(s) {
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}
</script>
</body>
</html>"""

# ── Entry Point ───────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="PentoScan — Automated PTES + OWASP penetration test scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("target", help="Target URL (https://example.com) or IP/CIDR (192.168.1.0/24)")
    parser.add_argument("--port", type=int, default=UI_PORT, help=f"Browser UI port (default: {UI_PORT})")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Interface for the browser UI (default: 127.0.0.1, this machine only). "
                             "The UI has no login: only expose it on a network you trust.")
    parser.add_argument("--no-ui", action="store_true", help="Run without browser UI")
    parser.add_argument("--skip-offensive", action="store_true", help="Skip SQLMap and Hydra phases")
    parser.add_argument("--output", default="./output", help="Output directory (default: ./output)")
    args = parser.parse_args()

    global OUTPUT_DIR
    OUTPUT_DIR = Path(args.output)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print(f"""
╔═══════════════════════════════════════════════════════════════╗
║              PENTOSCAN v{VERSION} — Starting                     ║
╠═══════════════════════════════════════════════════════════════╣
║  Target  : {args.target:<51} ║
║  Output  : {str(OUTPUT_DIR.absolute()):<51} ║
║  UI Port : {str(args.port):<51} ║
╚═══════════════════════════════════════════════════════════════╝
    """)

    # Start scan in background thread
    scan_thread = threading.Thread(
        target=run_scan,
        args=(args.target, args.skip_offensive),
        daemon=True
    )

    if not args.no_ui:
        # Open browser after short delay
        def open_browser():
            time.sleep(2)
            webbrowser.open(f"http://localhost:{args.port}")
        threading.Thread(target=open_browser, daemon=True).start()

    scan_thread.start()

    if not args.no_ui:
        print(f"[*] Browser UI: http://localhost:{args.port}")
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print(f"[!] WARNING: dashboard exposed on {args.host}:{args.port} with no login. "
                  "Anyone who can reach it can read results and approve offensive phases.")
        socketio.run(app, host=args.host, port=args.port, debug=False, allow_unsafe_werkzeug=True)
    else:
        scan_thread.join()


if __name__ == "__main__":
    main()
