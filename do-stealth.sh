#!/bin/bash
# Do-Stealth: Zero-Trust Stealth Firewall & Trap for Docker-enabled Hosts
# Author: Garfield Wang
# License: MIT
# Version: 1.0 (Production)

# --- Runtime Environment Check ---
if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run as root."
  exit 1
fi

echo "[*] Initializing Do-Stealth Zero-Trust Firewall..."

# ==================== [ Configuration ] ====================
# 1. Infrastructure Absolute Whitelist (Gateways, DHCP, VPN/ZPA proxies, etc. Allow all protocols)
#    !!! MUST be modified to match your actual network IP environment !!!
TRUSTED_IPS=(
    "192.168.1.254/32"  # Example: Default Gateway
    "10.0.0.10/32"      # Example: Primary DHCP Server
    "10.0.0.11/32"      # Example: Secondary DHCP Server
    "172.16.100.0/24"   # Example: Corporate VPN / App Connector
    "172.16.0.0/12"     # Example: Docker Subnets
)

# 2. Legitimate public TCP service ports on the host (e.g., custom SSH port, comma-separated)
HOST_TCP_PORTS="2222"

# 3. Trap ban duration (in seconds, 3600 = 1 hour)
BAN_TIME=3600
# ========================================================

# --- Safe Mode Deployment ---
echo "[*] Initiating Safe Mode (60s rollback mechanism)..."
iptables-save > /tmp/iptables-stealth-backup
# Start background daemon: Force rollback to previous rules if not explicitly killed within 60 seconds
( sleep 60; iptables-restore < /tmp/iptables-stealth-backup; echo -e "\n[!] Timeout. Firewall rules rolled back." ) &
ROLLBACK_PID=$!

# --- Firewall Rule Application ---
echo "[*] Applying Zero-Trust Rules (INPUT & DOCKER-USER)..."

# Temporarily set default policy to ACCEPT to prevent disconnection during execution
iptables -P INPUT ACCEPT

# === [ 1. Host INPUT Chain ] ===
iptables -F INPUT

# Allow loopback and established/related connections
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Inject absolute whitelist
for ip in "${TRUSTED_IPS[@]}"; do
    iptables -A INPUT -s "$ip" -j ACCEPT
done

# Blacklist drop (Update ban time for captured malicious IPs and drop)
iptables -A INPUT -m recent --name do_stealth --update --seconds $BAN_TIME -j DROP

# Allow legitimate host service ports
iptables -A INPUT -p tcp -m multiport --dports $HOST_TCP_PORTS -j ACCEPT

# Trap execution: Unauthorized TCP SYN and ICMP Ping trigger IP ban and drop
iptables -A INPUT -p tcp --syn -m recent --name do_stealth --set -j DROP
iptables -A INPUT -p icmp --icmp-type 8 -m recent --name do_stealth --set -j DROP

# Global fallback drop
iptables -P INPUT DROP


# === [ 2. Container DOCKER-USER Chain ] ===
iptables -F DOCKER-USER

# Container internal communication and basic state pass-through
iptables -A DOCKER-USER -m state --state ESTABLISHED,RELATED -j ACCEPT

# Inject absolute whitelist bypass mechanism
for ip in "${TRUSTED_IPS[@]}"; do
    iptables -A DOCKER-USER -s "$ip" -j RETURN
done

# Synchronized blacklist drop (Triggered on host, blocked at container edge)
iptables -A DOCKER-USER -m recent --name do_stealth --update --seconds $BAN_TIME -j DROP

# Return legitimate traffic to Docker native rules
iptables -A DOCKER-USER -j RETURN


# --- Survival Confirmation ---
echo "------------------------------------------------"
echo "[?] Do-Stealth is currently ACTIVE."
read -t 45 -p "Are you still connected via SSH? Press 'y' to confirm and lock rules (timeout in 45s): " CONFIRM

if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
    # User confirmed connection, cancel rollback timer
    kill $ROLLBACK_PID 2>/dev/null
    rm -f /tmp/iptables-stealth-backup
    echo -e "\n[*] Success: Rules locked in. The host is now a stealth blackbox."
    echo "[i] Run 'netfilter-persistent save' to make rules persistent across reboots."
else
    # User disconnected or timeout, trigger rollback
    echo -e "\n[*] Warning: No confirmation received. Rolling back to previous state..."
    iptables-restore < /tmp/iptables-stealth-backup
    kill $ROLLBACK_PID 2>/dev/null
fi
