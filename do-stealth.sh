#!/bin/bash
# Do-Stealth: Zero-Trust Stealth Firewall & Trap for Docker-enabled Hosts
# Author: Garfield Wang
# License: MIT
# Version: 1.0 (Production)

# --- 运行环境检查 ---
if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run as root."
  exit 1
fi

echo "[*] Initializing Do-Stealth Zero-Trust Firewall..."

# ==================== [ 预设配置区 ] ====================
# 1. 基础设施绝对白名单 (网关、DHCP、VPN/ZPA代理等，全协议放行)
#    !!! 请务必修改为匹配你实际网络环境的 IP !!!
TRUSTED_IPS=(
    "192.168.1.254/32"  # Example: Default Gateway
    "10.0.0.10/32"      # Example: Primary DHCP Server
    "10.0.0.11/32"      # Example: Secondary DHCP Server
    "172.16.100.0/24"   # Example: Corporate VPN / App Connector
)

# 2. 宿主机对外公开的合法 TCP 业务端口 (如高位 SSH 端口，多个用逗号分隔)
HOST_TCP_PORTS="2222"

# 3. 陷阱封锁时长 (单位：秒，3600 = 1小时)
BAN_TIME=3600
# ========================================================

# --- 安全回滚机制部署 ---
echo "[*] Initiating Safe Mode (60s rollback mechanism)..."
iptables-save > /tmp/iptables-stealth-backup
# 启动后台守护进程：如果 60 秒内未被主动 kill，则强制恢复原有规则
( sleep 60; iptables-restore < /tmp/iptables-stealth-backup; echo -e "\n[!] Timeout. Firewall rules rolled back." ) &
ROLLBACK_PID=$!

# --- 防火墙规则下发 ---
echo "[*] Applying Zero-Trust Rules (INPUT & DOCKER-USER)..."

# 临时放行，防止执行中途断网
iptables -P INPUT ACCEPT

# === [ 1. 宿主机 INPUT 链 ] ===
iptables -F INPUT

# 基础状态放行
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 注入绝对白名单
for ip in "${TRUSTED_IPS[@]}"; do
    iptables -A INPUT -s "$ip" -j ACCEPT
done

# 黑名单拦截 (更新已捕获恶意 IP 的封锁时间并丢弃)
iptables -A INPUT -m recent --name do_stealth --update --seconds $BAN_TIME -j DROP

# 放行宿主机合法业务端口
iptables -A INPUT -p tcp -m multiport --dports $HOST_TCP_PORTS -j ACCEPT

# 陷阱收网：未授权的 TCP SYN 与 ICMP Ping，触发拉黑并丢弃
iptables -A INPUT -p tcp --syn -m recent --name do_stealth --set -j DROP
iptables -A INPUT -p icmp --icmp-type 8 -m recent --name do_stealth --set -j DROP

# 全局兜底丢弃
iptables -P INPUT DROP


# === [ 2. 容器 DOCKER-USER 链 ] ===
iptables -F DOCKER-USER

# 容器内部通信与基础状态放行 (兼容 172.16.0.0/12 微服务互访)
iptables -A DOCKER-USER -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A DOCKER-USER -s 172.16.0.0/12 -j ACCEPT

# 注入绝对白名单直通机制
for ip in "${TRUSTED_IPS[@]}"; do
    iptables -A DOCKER-USER -s "$ip" -j RETURN
done

# 同步黑名单拦截 (宿主机踩雷，容器侧联动封杀)
iptables -A DOCKER-USER -m recent --name do_stealth --update --seconds $BAN_TIME -j DROP

# 正常业务流量交还 Docker 原生规则处理
iptables -A DOCKER-USER -j RETURN


# --- 存活确认 ---
echo "------------------------------------------------"
echo "[?] Do-Stealth is currently ACTIVE."
read -t 45 -p "Are you still connected via SSH? Press 'y' to confirm and lock rules (timeout in 45s): " CONFIRM

if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
    # 用户确认存活，取消回滚定时器
    kill $ROLLBACK_PID 2>/dev/null
    rm -f /tmp/iptables-stealth-backup
    echo -e "\n[*] Success: Rules locked in. The host is now a stealth blackbox."
    echo "[i] Run 'netfilter-persistent save' to make rules persistent across reboots."
else
    # 用户断联或超时未按 Y，执行回滚
    echo -e "\n[*] Warning: No confirmation received. Rolling back to previous state..."
    iptables-restore < /tmp/iptables-stealth-backup
    kill $ROLLBACK_PID 2>/dev/null
fi
