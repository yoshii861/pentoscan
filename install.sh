#!/bin/bash
# ╔═══════════════════════════════════════════════════════════════╗
# ║           PentoScan — Installation Script                    ║
# ║           Run on Kali Linux as root or with sudo             ║
# ╚═══════════════════════════════════════════════════════════════╝

set -e
CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${CYAN}"
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║              PENTOSCAN — Installation                         ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check Kali
if ! grep -qi "kali" /etc/os-release 2>/dev/null; then
    echo -e "${YELLOW}[!] Warning: Not detected as Kali Linux. Some tools may not be available.${NC}"
fi

echo -e "${CYAN}[*] Updating apt...${NC}"
apt-get update -qq

echo -e "${CYAN}[*] Installing system tools...${NC}"
apt-get install -y -qq \
    nmap \
    nikto \
    gobuster \
    whatweb \
    sslscan \
    sqlmap \
    hydra \
    curl \
    whois \
    dnsutils \
    enum4linux \
    seclists \
    subfinder \
    theharvester \
    exploitdb \
    2>/dev/null || true

echo -e "${CYAN}[*] Installing Python dependencies...${NC}"
pip3 install flask flask-socketio eventlet --break-system-packages -q

echo -e "${CYAN}[*] Making pentoscan.py executable...${NC}"
chmod +x pentoscan.py

echo -e "${GREEN}"
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║                 Installation Complete!                        ║"
echo "╠═══════════════════════════════════════════════════════════════╣"
echo "║  Run: python3 pentoscan.py <target>                          ║"
echo "║                                                               ║"
echo "║  Examples:                                                    ║"
echo "║    python3 pentoscan.py https://target.com                   ║"
echo "║    python3 pentoscan.py 192.168.1.10                         ║"
echo "║    python3 pentoscan.py 192.168.1.0/24                       ║"
echo "║    python3 pentoscan.py target.com --skip-offensive          ║"
echo "║                                                               ║"
echo "║  Browser UI opens automatically at: http://localhost:8888    ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"
