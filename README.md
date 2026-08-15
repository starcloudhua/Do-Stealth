# Do-Stealth: A lightweight, One-Way Transparent Zero-Trust Kernel Trap

**Do-Stealth** is a lightweight, kernel-level defense architecture designed to silently neutralize network scanning and lateral movement without relying on user-space daemons. 

Traditional boundary defenses rely heavily on static IP-segment trust models or reactive log-parsing tools (like fail2ban). Do-Stealth abandons this paradigm. By leveraging the Linux Netfilter `recent` module, it turns the entire host operating system into a "stealth blackbox" that only responds to dynamically whitelisted business ports, instantly trapping and dropping unsolicited TCP SYN probes at the lowest level of the network stack.

## Core Philosophy

1. **Protocol Stack Dimensional Reduction**
   Unlike user-space IDS/IPS that consume CPU cycles to parse logs or match payload signatures, Do-Stealth operates entirely in kernel-space. Unsolicited TCP SYN packets are dropped in the `INPUT` chain before a socket is even allocated or a 3-way handshake is attempted. It saves system resources by destroying malicious traffic at the perimeter.

2. **Mathematical Asymmetric Defense**
   In a 65,535-port landscape, commercial scanners (e.g., Nessus, Nmap) typically probe well-known low ports first. Do-Stealth arms all non-business ports as tripwires. A scanner's first misstep triggers an instant kernel-level IP ban (e.g., 1 hour), rendering all subsequent probes against the host mathematically impossible.

3. **Zero-Trust Self-Adaptation**
   Static hardcoding leads to self-inflicted lockouts. Do-Stealth dynamically reads the system state (`ss` to find listening ports, `ip route` for gateways) to auto-generate the whitelist. It blindly distrusts the local subnet, perfectly mitigating internal compliance scanning friction and unauthorized lateral movement without alerting the security scanners (returning absolute silence rather than RST).

4. **One-Way Transparency**
   By relying on `ESTABLISHED, RELATED` connection tracking, the host can freely initiate outbound monitoring probes (SNMP, ICMP, NTP) and receive traffic, maintaining full visibility of the network while remaining entirely invisible to unauthorized inbound scans.

## The 4-Phase Execution Pipeline

Do-Stealth logic is executed strictly sequentially in the firewall tables:

*   **Phase 1: Dynamic Discovery**
    The script probes the OS context to identify active critical services (e.g., SSH, Zabbix), and explicitly extracts the Default Gateway and DHCP Server IPs from the network configuration.
*   **Phase 2: Base Immunity**
    Secures survival baselines. Allows loopback (`lo`) and all stateful return traffic (`ESTABLISHED, RELATED`). Explicitly drops global inbound ICMP to prevent ping sweeps.
*   **Phase 3: Absolute Whitelist**
    Injects the ports and IPs discovered in Phase 1. Grants exclusive ICMP (Ping) access strictly to the Gateway and DHCP server to maintain infrastructure health. Beyond this point, no cross-subnet or intra-subnet traffic is trusted.
*   **Phase 4: Full-Port Blackhole Trap**
    The net. Any TCP SYN packet that survives the first three phases is explicitly unsolicited. The source IP is immediately logged into the kernel's hash table and dropped. A timeout counter is refreshed upon every subsequent packet.

## Proof of Concept (Core Logic)

```bash
# 1. Base Immunity
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 2. Dynamic Whitelist (e.g., auto-discovered business ports)
iptables -A INPUT -s $GATEWAY_IP -p icmp -j ACCEPT
iptables -A INPUT -s $DHCP_IP -p icmp -j ACCEPT
iptables -A INPUT -p tcp -m multiport --dports $AUTO_DISCOVERED_PORTS -j ACCEPT

# 3. Trap Execution & Blackhole
iptables -A INPUT -m recent --name do_stealth --update --seconds 3600 -j DROP
iptables -A INPUT -p tcp --syn -m recent --name do_stealth --set -j DROP

# 4. Catch-all Drop (Enforce absolute stealth for UDP/ICMP and unknown traffic)
iptables -A INPUT -j DROP
```

## Operations & Troubleshooting

Do-Stealth uses the kernel's `xt_recent` module to track and block malicious IPs in memory. You can monitor and interact with this trap mechanism directly via the `/proc` filesystem. 

> **Note:** All the following commands must be executed as `root`.

**1. View Trapped IPs & Drop Logs**
Check the current blacklist, including the trapped IPs and their packet hit counts:
```bash
cat /proc/net/xt_recent/do_stealth
```

**2. Remove a Specific IP (Unban)**
If a legitimate IP accidentally triggers the trap, you can manually remove it from the blacklist:

```bash
echo -<IP_ADDRESS> > /proc/net/xt_recent/do_stealth
```
# Example: echo -192.168.1.100 > /proc/net/xt_recent/do_stealth

**3. Flush the Entire Blacklist**
To clear all trapped IPs from memory instantly:

```bash
echo / > /proc/net/xt_recent/do_stealth
```


## Project Status & Disclaimer

**[WIP] Proof of Concept Phase**

The core `iptables` logic outlined above represents the architectural foundation. A fully automated, dynamic self-discovery Bash script (`do-stealth.sh`) is currently under development and pending sandbox validation. 

*Warning: This architecture is highly aggressive. Do not deploy these raw rules directly into production or remote environments without manual validation and a fallback mechanism, as it may result in permanent lockouts.*



