#!/bin/bash
# Do-Stealth: One-Way Transparent Zero-Trust Kernel Trap
# Author: Jiahua (Garfield) Wang
# License: MIT
# Version: 0.1-alpha (PoC)

# --- 运行环境检查 ---
if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run as root."
  exit 1
fi

# --- 预设配置区 ---
# DHCP 服务器 IP (如果与网关不同，请手动填写，留空则默认等同于网关)
CUSTOM_DHCP_IP=""
TRAP_TIMEOUT=3600

echo "[*] Phase 1: Dynamic Discovery..."

# 1. 动态获取网关
GATEWAY_IP=$(ip route | awk '/default/ {print $3}' | head -n 1)
echo " -> Discovered Gateway: $GATEWAY_IP"

# 2. 动态获取 DHCP (使用自定义或降级为网关)
DHCP_IP=${CUSTOM_DHCP_IP:-$GATEWAY_IP}
if [ "$DHCP_IP" != "$GATEWAY_IP" ]; then
    echo " -> Discovered DHCP: $DHCP_IP"
fi

# 3. 动态获取真实监听的 TCP 业务端口 (排除本地环回)
AUTO_PORTS=$(ss -tnl | awk 'NR>1 {print $4}' | grep -v '127.0.0.1' | awk -F':' '{print $NF}' | sort -nu | tr '\n' ',' | sed 's/,$//')
echo " -> Discovered TCP Ports: $AUTO_PORTS"

# --- 安全回滚机制部署 ---
echo "[*] Initiating Safe Mode (60s rollback mechanism)..."
iptables-save > /tmp/iptables-stealth-backup
# 启动后台守护进程：如果 60 秒内未被主动 kill，则强制恢复原有规则
( sleep 60; iptables-restore < /tmp/iptables-stealth-backup; echo -e "\n[!] Timeout. Firewall rules rolled back." ) &
ROLLBACK_PID=$!

# --- 防火墙规则下发 ---
echo "[*] Phase 2 & 3: Applying Immunity and Whitelist..."

# 仅清空 INPUT 链，防止干扰主机的 NAT 或转发规则
iptables -F INPUT

# 基础协议免疫
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 核心基础设施 ICMP 授权
if [ -n "$GATEWAY_IP" ]; then
    iptables -A INPUT -s "$GATEWAY_IP" -p icmp -j ACCEPT
fi
if [ -n "$DHCP_IP" ] && [ "$DHCP_IP" != "$GATEWAY_IP" ]; then
    iptables -A INPUT -s "$DHCP_IP" -p icmp -j ACCEPT
fi

# 业务端口放行
if [ -n "$AUTO_PORTS" ]; then
    iptables -A INPUT -p tcp -m multiport --dports "$AUTO_PORTS" -j ACCEPT
fi

echo "[*] Phase 4: Deploying Blackhole Trap..."
# 针对 TCP SYN 的陷阱收网与兜底拦截
iptables -A INPUT -m recent --name do_stealth --update --seconds $TRAP_TIMEOUT -j DROP
iptables -A INPUT -p tcp --syn -m recent --name do_stealth --set -j DROP
iptables -A INPUT -j DROP

# --- 存活确认 ---
echo "------------------------------------------------"
echo "[?] Do-Stealth is currently ACTIVE."
read -t 45 -p "Are you still connected via SSH? Press 'y' to confirm and lock rules (timeout in 45s): " CONFIRM

if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
    # 用户确认存活，取消回滚定时器
    kill $ROLLBACK_PID 2>/dev/null
    rm -f /tmp/iptables-stealth-backup
    echo -e "\n[*] Success: Rules locked in. The host is now a stealth blackbox."
else
    # 用户断联或超时未按 Y，执行回滚
    echo -e "\n[*] Warning: No confirmation received. Rolling back to previous state..."
    iptables-restore < /tmp/iptables-stealth-backup
    kill $ROLLBACK_PID 2>/dev/null
fi
