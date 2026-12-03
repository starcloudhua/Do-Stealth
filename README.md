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
- **Docker Container-Only Scans**: `chain forward` blocks any IP that was trapped on host `INPUT`. If a scanner *only* probes ports directly published by Docker containers (without touching closed host ports), traffic traverses `FORWARD` directly and will not hit `INPUT`'s trap rules.

---

## License

MIT License — see [LICENSE](LICENSE).
