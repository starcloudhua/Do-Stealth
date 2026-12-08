# Do-Stealth v2: A Lightweight, One-Way Transparent Zero-Trust Kernel Trap

**Do-Stealth** is a lightweight, kernel-level defense architecture powered by **Linux `nftables`**. It turns your Linux host (and optionally its Docker container edge) into a stealth blackbox that silently traps and bans unauthorized network scanners in kernel space—without user-space daemons, log parsers, or touching your existing firewall tables.

> [!NOTE]
> **What's New in v2.0 (Migrated from `iptables`/`xt_recent` to `nftables`)**
> - **Unified IPv4 + IPv6** protection via a single `inet` table (with RFC-compliant IPv6 NDP/PMTUD passthrough).
> - **No 100-IP limit**: Replaces legacy `xt_recent` (default 100-IP cap) with `nftables` O(1) dynamic timeout sets (`size 65535` by default).
> - **Non-destructive & atomic**: Operates exclusively inside `table inet do_stealth`. Never flushes existing UFW/firewalld/Docker/Tailscale rules, and disables cleanly with a single `nft delete table`.
> - **5-layer Anti-Lockout protection**: Semi-auto `init` discovery, pre-flight SSH port guard, `nft -c -f` kernel dry-run check, SIGHUP-proof rollback watchdog (`systemd-run` / `setsid`), and explicit boot persistence (`persist`).
> - **Safe Docker linkage**: Synchronizes the blacklist into `hook forward` (`policy accept`) without breaking container networking or crashing on non-Docker hosts.

---

## Core Philosophy

1. **Protocol Stack Dimensional Reduction**
   Unlike user-space IDS/IPS tools (e.g., `fail2ban`) that spend CPU parsing log files after handshakes occur, Do-Stealth operates entirely in Netfilter kernel space. Unsolicited TCP SYN packets hitting non-business ports are dropped before a socket or 3-way handshake is allocated.

2. **Mathematical Asymmetric Defense**
   Across 65,535 TCP ports, scanners (Nmap, Masscan, Nessus, internet bots) inevitably probe closed ports first. Do-Stealth arms every non-whitelisted port as a tripwire. A scanner's first misstep triggers an instant kernel-level IP ban (e.g., 1 hour, auto-refreshed on every retry), hiding even legitimate public ports (such as a custom SSH port) from subsequent probes.

3. **One-Way Transparency**
   Because `ct state established,related` is evaluated first, the host can freely initiate outbound connections, monitoring probes, package updates, and pings while remaining invisible to unauthorized inbound scans.

4. **Human-Verified Discovery (Zero Blind Exposure)**
   Blindly auto-whitelisting every socket reported by `ss` risks accidentally exposing internal databases (Redis, Postgres, MySQL). Instead, `do-stealth.sh init` inspects your host (SSH ports, gateways, Docker subnets, listening sockets) and generates a human-readable config file with **only SSH pre-enabled** and all other discovered sockets listed as comments for deliberate review.

---

## Why Not Just Use a Cloud Security Group?

A common question is: *"My cloud provider already offers a VPC firewall / security group—why run Do-Stealth inside the OS?"*

The answer comes down to **stateless amnesia vs. cross-port adaptive trapping**:

| Defense Approach | Behavior on Closed Ports | Protection for Your **Open** Ports (e.g., `443`, Custom SSH) |
| :--- | :--- | :--- |
| **Cloud Security Group Only** | Drops the probe and **immediately forgets the scanner**. | **None.** The same scanner continues unhindered until it hits your open `443` or high SSH port. |
| **Strict Cloud Security Group + Do-Stealth** | Cloud drops closed ports *before* they reach the VM, **starving Do-Stealth's tripwires**. | Weakened—scanners never step on a bait port, so they stay unbanned when reaching open ports. |
| **Do-Stealth Alone (No Outer Port Block)** | All ~65,530 non-business TCP ports act as **live tripwires**. | **Maximum.** One misstep on any closed port instantly hides your open `443` and SSH ports from that IP for `BAN_TIME` (1 hour). |
| **Hybrid Bait-Port Strategy** *(Best of Both Worlds)* | Cloud blocks bulk noise, but **deliberately leaves 3–5 top-scanned unlistening ports open** (e.g., `22`, `23`, `3389`, `8080`) to feed Do-Stealth. | **Strong.** Bulk flood noise stays at the cloud edge, while scanners probing classic bait ports still trigger a full-host 1-hour kernel ban. |

> [!TIP]
> Think of Do-Stealth as turning your unused ports from dead space into an **active shield for your open ports**. Even if a full-port scanner sweeps high ports looking for a randomized SSH port, it is mathematically almost guaranteed to trip a closed port first and vanish into a 1-hour blackhole.

---

## Production Field Test (~5 Days Across 4 Linux Distros)

Verified live across four production VPS instances running **Debian 11 (`nft 0.9.8`)**, **Debian 12 (`nft 1.0.6`)**, **Debian 13 (`nft 1.1.3`)**, and **Ubuntu 24.04 (`nft 1.0.9`)** with `BAN_TIME=3600`, `TRAP_TCP_SYN=true`, `TRAP_ICMP=false`, and `LOG_TRAPS=false`:

| Node Profile | OS / `nftables` | Observation Window | Traps Triggered | Active IPs in RAM | Repeat Probes Blackholed | Other Silent Drops |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Node A** (APAC Public VPS, Dual-Stack) | Debian 12 / `v1.0.6` | ~4.7 days | 39,757 v4 + 2,577 v6 | ~474 v4 + 36 v6 | 109,528 pkts | 141,589 pkts |
| **Node B** (US Budget VPS, No Outer FW) | Ubuntu 24.04 / `v1.0.9` | ~4.7 days | 44,117 v4 | ~541 v4 | **431,739 pkts** | 4,376 pkts |
| **Node C** (US Residential-IP VPS)* | Debian 11 / `v0.9.8` | 10.5 hrs *(post-reboot)* | 3,508 v4 | ~481 v4 | 6,390 pkts | 461 pkts |
| **Node D** (Cloud VM w/ VPC FW + `3389` Bait) | Debian 13 / `v1.1.3` | ~4.7 days | 1,634 v4 | ~15 v4 | 1,432 pkts | 2,124 pkts |
| **4-Node Total** | **4 Distros** | — | **91,593** | **~1,547** | **549,089 pkts** | **148,550 pkts** |

<sub>*Node C experienced an unplanned hypervisor hard-reboot during the test; `do-stealth.service` recovered automatically on boot with zero manual intervention or lockouts.</sub>

**Key Takeaways from Real-World Data:**
- **~789,000+ malicious/probe packets silently dropped** with **0 bytes of disk logs** and **0 user-space daemons**.
- **Self-stabilizing kernel RAM**: Despite 91k+ trap events, automatic 1-hour TTL expiration keeps each public node's active set steady at **~470–540 IPs (< 100 KB RAM)**.
- **Why legacy `xt_recent` (100-IP default limit) is obsolete**: On public VPSes, 100 distinct scanners arrive within **6–15 minutes**; `nftables` dynamic sets (`size 65535`) absorb bursts effortlessly.
- **High repeat-scan suppression**: On noisy budget VPS ranges (Node B), each trapped scanner attempted **~9.8 follow-up probes** on average—all swallowed silently before ever reaching open services.
- **IPv6 is actively scanned too**: Node A trapped **2,577 IPv6 TCP scans** in under 5 days, validating the unified `inet` dual-stack design.
- **Even a single bait port works**: Behind a strict cloud VPC firewall (Node D), leaving just one unlistening bait port (`3389`) open still caught **1,634** scanners and blocked **1,432** follow-up probes.

---

## Packet Evaluation Pipeline (`table inet do_stealth`)

Rules in `chain input` (`priority -10; policy drop`, evaluated before existing `iptables`/UFW `filter` chains at priority `0`, after `PREROUTING` NAT/port-hopping) execute strictly in this order:

| Phase | Rule Logic | Purpose |
| :--- | :--- | :--- |
| **1. Base Immunity** | `lo`, `TRUSTED_INTERFACES`, `ct state established,related`, drop `invalid` | Preserves local IPC, VPN/mesh tunnels (`awg*`/`wg*`/`tailscale0`, evaluated before `invalid` for asymmetric routing like `babeld`), and existing SSH sessions. |
| **2. Infrastructure** | IPv6 NDP/PMTUD (`hoplimit 255`), optional DHCPv4/v6 | Keeps IPv6 neighbor discovery and cloud VPS DHCP leases alive. |
| **3. Absolute IP Whitelist** | `@trusted_v4`, `@trusted_v6` | Admin jump hosts, monitoring servers, and gateways bypass the trap completely. |
| **4. Blacklist Drop** | `@blacklist_v4` / `@blacklist_v6` (`update` + `drop`) | **Evaluated BEFORE business ports!** Trapped IPs are dropped and their ban timer refreshes on every packet. |
| **5. Business Ports** | `@allowed_tcp_ports`, `@allowed_udp_ports` | Explicitly allowed public ports (e.g., SSH, 80, 443, WireGuard). |
| **6. Stealth Trap** | Unsolicited TCP `SYN` (and optional ICMP Echo) -> `add @blacklist` + `drop` | First unauthorized probe immediately bans the source IP in kernel memory. |
| **7. Silent Catch-All** | `drop` | Silently drops UDP scans, FIN/NULL/XMAS scans, and ping sweeps (zero `RST` / `ICMP unreachable` leaks). |

If `ENABLE_FORWARD_SYNC=true`, a lightweight `chain forward` (`priority -10; policy accept`) checks the **same** `@blacklist_v4` / `@blacklist_v6` sets so any scanner caught on the host is immediately blocked from reaching published Docker containers as well.

---

## Quick Start (Safe VPS Deployment)

### Prerequisites
- Linux kernel with `nftables` (`nft` installed, e.g., `sudo apt install nftables`).
- Root / `sudo` access.
- **Recommended**: Keep your VPS provider's out-of-band web console (VNC/serial) accessible during your first deployment, just as good operational hygiene.

### Step 1: Clone & Generate Config
```bash
git clone https://github.com/starcloudhua/Do-Stealth.git
cd Do-Stealth
chmod +x do-stealth.sh

sudo ./do-stealth.sh init
```

### Step 2: Review `/etc/do-stealth/do-stealth.conf`
```bash
sudo nano /etc/do-stealth/do-stealth.conf
```
- Verify `HOST_TCP_PORTS` includes your SSH port and any public ports you actually need (e.g., `"22,80,443"`).
- Optionally add your static admin IP or VPN interface (`"tailscale0"`, `"wg0"`) to `TRUSTED_IPV4` / `TRUSTED_INTERFACES`.
- Keep `BAN_TIME=300` (5 minutes) and `TRAP_ICMP=false` during initial testing; raise `BAN_TIME=3600` once verified.

### Step 3: Dry-Run & Anti-Lockout Verification
```bash
sudo ./do-stealth.sh check
```
This validates your config, checks that your active SSH port is protected, verifies kernel compilation via `nft -c -f`, and prints the exact ruleset without touching the live firewall.

### Step 4: Apply in Safe Mode (Auto-Rollback)
```bash
sudo ./do-stealth.sh apply
```
1. A **SIGHUP-proof watchdog** (`systemd-run` timer or detached `setsid` fallback) is armed for 60 seconds.
2. `table inet do_stealth` is loaded atomically.
3. **CRITICAL**: Keep your current terminal open and **open a SECOND SSH terminal** to confirm you can establish a brand-new SSH login!
4. Press `y` in the first terminal to lock the rules in. If you lose connectivity or don't confirm, the watchdog automatically deletes `table inet do_stealth` after 60 seconds.

### Step 5: Monitor & Persist (Optional)
```bash
# View hit counters and currently trapped IPs with remaining ban TTLs
sudo ./do-stealth.sh status

# Once verified, enable boot persistence via systemd
sudo ./do-stealth.sh persist
```

---

## CLI Operations Reference

```bash
sudo ./do-stealth.sh init             # Inspect host & generate /etc/do-stealth/do-stealth.conf
./do-stealth.sh render -c <file>      # Render nftables ruleset to stdout (no root required)
sudo ./do-stealth.sh check            # Kernel syntax dry-run (nft -c -f) + SSH guard check
sudo ./do-stealth.sh apply            # Apply with 60s SIGHUP-proof rollback watchdog
sudo ./do-stealth.sh apply --dry-run  # Validate & preview without applying
sudo ./do-stealth.sh status           # Show drop/trap counters and banned IPs + remaining TTL
sudo ./do-stealth.sh unban 1.2.3.4    # Immediately unban an IPv4 or IPv6 address
sudo ./do-stealth.sh ban 1.2.3.4      # Manually ban an IPv4 or IPv6 address
sudo ./do-stealth.sh flush            # Clear all banned IPs while keeping firewall active
sudo ./do-stealth.sh disable          # Non-destructively remove table inet do_stealth
sudo ./do-stealth.sh persist          # Save ruleset & enable systemd boot service
sudo ./do-stealth.sh unpersist        # Disable & remove systemd boot service
```

---

## Threat Model & Important Caveats

Do-Stealth is **opinionated and aggressive by design**. Understand its boundaries before deploying:

- **Best suited for**: Personal VPS instances, homelabs, bastion hosts, Docker hosts, and internal servers defending against automated port scanners and lateral movement.
- **Not ideal for**: High-traffic public gateways serving many legitimate users behind shared NAT / CGNAT if those users might accidentally probe closed ports (one bad client behind a shared NAT IP will ban the entire NAT IP for `BAN_TIME`).
- **Spoofed-SYN Risk**: Because trapping occurs on the first TCP `SYN` (before the 3-way handshake completes), an attacker capable of IP source spoofing (e.g., on an unprotected LAN) could forge a `SYN` from a legitimate IP to trigger a temporary ban against it. Mitigate this by adding critical admin/monitoring/gateway IPs to `TRUSTED_IPV4`/`TRUSTED_IPV6` (or accessing management ports over a trusted VPN interface like WireGuard/Tailscale).
- **ICMP Ping Trapping (`TRAP_ICMP`)**: Disabled by default (`false`). Pings are still silently dropped for stealth, but an accidental `ping` from your own un-whitelisted machine will not lock you out of SSH. Enable `TRAP_ICMP=true` only if you want Ping probes to trigger IP bans.
- **Why Unsolicited UDP Is Dropped Instead of Trapped**: Unlike TCP `SYN`, UDP is connectionless and frequently sees stray/late internet packets as well as wide port-hopping ranges (e.g., WireGuard/AmneziaWG/Hysteria2). Silently dropping un-whitelisted UDP ports (`policy drop`, suppressing `ICMP Port Unreachable`) already achieves full stealth against `nmap -sU` without risking self-lockout.
- **NAT / Port-Hopping Ordering (`PREROUTING` -> `INPUT`)**: Because `chain input` runs at `priority -10` *after* `PREROUTING` `dstnat` (`-100`), UDP port-hopping rules (e.g., `REDIRECT` `20000:60000 -> 443`) rewrite the destination port before Do-Stealth evaluates the packet—so you only need to whitelist the real backend listen port in `HOST_UDP_PORTS`.
- **Docker Container-Only Scans**: `chain forward` blocks any IP that was trapped on host `INPUT`. If a scanner *only* probes ports directly published by Docker containers (without touching closed host ports), traffic traverses `FORWARD` directly and will not hit `INPUT`'s trap rules.

---

## License

MIT License — see [LICENSE](LICENSE).
