#!/usr/bin/env bash
# ==============================================================================
# Do-Stealth v2.0 — Zero-Trust Kernel Stealth Firewall & Port-Scan Trap
# Powered by Linux nftables (Unified IPv4 + IPv6, Atomic Reload, Docker-Safe)
#
# Author:  Garfield Wang
# License: MIT
# Repo:    https://github.com/starcloudhua/Do-Stealth
# ==============================================================================

set -euo pipefail

readonly VERSION="2.0.0"
readonly TABLE_FAMILY="inet"
readonly TABLE_NAME="do_stealth"
readonly DEFAULT_CONFIG_DIR="/etc/do-stealth"
readonly DEFAULT_CONFIG_FILE="${DEFAULT_CONFIG_DIR}/do-stealth.conf"
readonly PERSIST_RULESET_FILE="${DEFAULT_CONFIG_DIR}/ruleset.nft"
readonly SYSTEMD_UNIT_NAME="do-stealth.service"
readonly SYSTEMD_UNIT_FILE="/etc/systemd/system/${SYSTEMD_UNIT_NAME}"

# Runtime options
CONFIG_FILE="${DEFAULT_CONFIG_FILE}"
FORCE=false
NO_CONFIRM=false
DRY_RUN=false

# Color helpers (only when stdout is a TTY)
if [[ -t 1 ]]; then
    C_RED='\033[0;31m'
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[0;33m'
    C_BLUE='\033[0;34m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_RED='' C_GREEN='' C_YELLOW='' C_BLUE='' C_BOLD='' C_RESET=''
fi

info()    { echo -e "${C_BLUE}[*]${C_RESET} $*"; }
ok()      { echo -e "${C_GREEN}[+]${C_RESET} $*"; }
warn()    { echo -e "${C_YELLOW}[!]${C_RESET} $*" >&2; }
err()     { echo -e "${C_RED}[x]${C_RESET} $*" >&2; }
die()     { err "$*"; exit 1; }

# ------------------------------------------------------------------------------
# Utilities
# ------------------------------------------------------------------------------

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "This command must be run as root (try: sudo $0 $*)."
    fi
}

find_nft() {
    local bin
    bin="$(command -v nft 2>/dev/null || true)"
    if [[ -z "${bin}" && -x /usr/sbin/nft ]]; then
        bin="/usr/sbin/nft"
    elif [[ -z "${bin}" && -x /sbin/nft ]]; then
        bin="/sbin/nft"
    fi
    if [[ -z "${bin}" ]]; then
        die "'nft' (nftables) not found. Install it first (e.g. apt install nftables)."
    fi
    echo "${bin}"
}

is_positive_int() {
    [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

is_bool() {
    [[ "$1" == "true" || "$1" == "false" ]]
}

is_valid_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 ))
}

validate_port_spec() {
    local label="$1"
    local raw="$2"
    local cleaned token start end
    cleaned="$(echo "${raw}" | tr -d '[:space:]')"
    [[ -z "${cleaned}" ]] && return 0

    local IFS=','
    for token in ${cleaned}; do
        [[ -z "${token}" ]] && continue
        if [[ "${token}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            start="${BASH_REMATCH[1]}"
            end="${BASH_REMATCH[2]}"
            if ! is_valid_port "${start}" || ! is_valid_port "${end}" || (( 10#${start} > 10#${end} )); then
                die "Invalid port range '${token}' in ${label}."
            fi
        elif is_valid_port "${token}"; then
            :
        else
            die "Invalid port '${token}' in ${label}. Use ports (1-65535) or ranges (e.g. 8000-8010)."
        fi
    done
}

join_by() {
    local sep="$1"
    shift
    local out="" item
    for item in "$@"; do
        if [[ -z "${out}" ]]; then
            out="${item}"
        else
            out+="${sep}${item}"
        fi
    done
    echo "${out}"
}

# Normalize comma-separated port list into nftables element list ("22, 80, 443")
format_port_elements() {
    local raw="$1"
    local cleaned token
    local -a items=()
    cleaned="$(echo "${raw}" | tr -d '[:space:]')"
    [[ -z "${cleaned}" ]] && return 0

    local IFS=','
    for token in ${cleaned}; do
        [[ -n "${token}" ]] && items+=("${token}")
    done

    join_by ", " "${items[@]}"
}

# Check if a single port number is covered by a comma-separated port/range spec
port_in_spec() {
    local target="$1"
    local raw="$2"
    local cleaned token start end
    cleaned="$(echo "${raw}" | tr -d '[:space:]')"
    [[ -z "${cleaned}" ]] && return 1

    local IFS=','
    for token in ${cleaned}; do
        [[ -z "${token}" ]] && continue
        if [[ "${token}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            start="${BASH_REMATCH[1]}"
            end="${BASH_REMATCH[2]}"
            if (( 10#${target} >= 10#${start} && 10#${target} <= 10#${end} )); then
                return 0
            fi
        elif [[ "${token}" =~ ^[0-9]+$ ]] && (( 10#${target} == 10#${token} )); then
            return 0
        fi
    done
    return 1
}

validate_ipv4_cidr() {
    local entry="$1"
    # Allow IPv4 address with optional /0..32 prefix
    if [[ ! "${entry}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$ ]]; then
        return 1
    fi
    local ip="${entry%%/*}"
    local IFS='.'
    local -a octets=(${ip})
    local o
    for o in "${octets[@]}"; do
        (( 10#${o} >= 0 && 10#${o} <= 255 )) || return 1
    done
    return 0
}

validate_ipv6_cidr() {
    local entry="$1"
    # Strict character & structure check for IPv6/CIDR to prevent nft injection
    [[ "${entry}" =~ ^[0-9a-fA-F:]+(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$ ]] && [[ "${entry}" == *:* ]]
}

validate_single_ipv4() {
    local entry="$1"
    [[ "${entry}" != */* ]] && validate_ipv4_cidr "${entry}"
}

validate_single_ipv6() {
    local entry="$1"
    [[ "${entry}" != */* ]] && validate_ipv6_cidr "${entry}"
}

validate_iface_name() {
    local entry="$1"
    # Linux interface names (max 15 chars, plus optional trailing wildcard '*')
    [[ "${entry}" =~ ^[a-zA-Z0-9._-]{1,15}\*?$ ]]
}

# ------------------------------------------------------------------------------
# Configuration Loading & Validation
# ------------------------------------------------------------------------------

set_default_config() {
    TRUSTED_IPV4=()
    TRUSTED_IPV6=()
    TRUSTED_INTERFACES=()
    HOST_TCP_PORTS="22"
    HOST_UDP_PORTS=""
    BAN_TIME=3600
    BLACKLIST_MAX_SIZE=65535
    TRAP_TCP_SYN=true
    TRAP_ICMP=false
    LOG_TRAPS=false
    ALLOW_DHCP=true
    ENABLE_FORWARD_SYNC=true
    FORWARD_TRUSTED_INTERFACES=("docker*" "br-*" "veth*")
    ROLLBACK_TIMEOUT=60
}

load_config() {
    local cfg="$1"
    if [[ ! -f "${cfg}" ]]; then
        die "Config file not found: ${cfg}\nRun 'sudo $0 init' to generate one, or specify '-c <path>'."
    fi

    set_default_config
    # shellcheck disable=SC1090
    source "${cfg}"

    # Validate numeric & boolean settings
    is_positive_int "${BAN_TIME}" || die "BAN_TIME must be a positive integer (got: '${BAN_TIME}')."
    is_positive_int "${BLACKLIST_MAX_SIZE}" || die "BLACKLIST_MAX_SIZE must be a positive integer (got: '${BLACKLIST_MAX_SIZE}')."
    is_positive_int "${ROLLBACK_TIMEOUT}" || die "ROLLBACK_TIMEOUT must be a positive integer (got: '${ROLLBACK_TIMEOUT}')."

    is_bool "${TRAP_TCP_SYN}" || die "TRAP_TCP_SYN must be 'true' or 'false'."
    is_bool "${TRAP_ICMP}" || die "TRAP_ICMP must be 'true' or 'false'."
    is_bool "${LOG_TRAPS}" || die "LOG_TRAPS must be 'true' or 'false'."
    is_bool "${ALLOW_DHCP}" || die "ALLOW_DHCP must be 'true' or 'false'."
    is_bool "${ENABLE_FORWARD_SYNC}" || die "ENABLE_FORWARD_SYNC must be 'true' or 'false'."

    # Validate ports
    validate_port_spec "HOST_TCP_PORTS" "${HOST_TCP_PORTS}"
    validate_port_spec "HOST_UDP_PORTS" "${HOST_UDP_PORTS}"

    # Validate IP arrays
    local item
    for item in "${TRUSTED_IPV4[@]+"${TRUSTED_IPV4[@]}"}"; do
        validate_ipv4_cidr "${item}" || die "Invalid IPv4/CIDR in TRUSTED_IPV4: '${item}'"
    done
    for item in "${TRUSTED_IPV6[@]+"${TRUSTED_IPV6[@]}"}"; do
        validate_ipv6_cidr "${item}" || die "Invalid IPv6/CIDR in TRUSTED_IPV6: '${item}'"
    done
    for item in "${TRUSTED_INTERFACES[@]+"${TRUSTED_INTERFACES[@]}"}"; do
        validate_iface_name "${item}" || die "Invalid interface pattern in TRUSTED_INTERFACES: '${item}'"
    done
    for item in "${FORWARD_TRUSTED_INTERFACES[@]+"${FORWARD_TRUSTED_INTERFACES[@]}"}"; do
        validate_iface_name "${item}" || die "Invalid interface pattern in FORWARD_TRUSTED_INTERFACES: '${item}'"
    done
}

# ------------------------------------------------------------------------------
# Environment Detection (SSH Anti-Lockout & Discovery)
# ------------------------------------------------------------------------------

detect_ssh_ports() {
    local -a ports=()
    local p

    # 1. Active SSH_CONNECTION server port (4th field)
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        p="$(awk '{print $4}' <<< "${SSH_CONNECTION}")"
        if is_valid_port "${p}"; then
            ports+=("${p}")
        fi
    fi

    # 2. sshd effective config (requires root on most distros)
    if command -v sshd >/dev/null 2>&1; then
        while IFS= read -r p; do
            if is_valid_port "${p}"; then
                ports+=("${p}")
            fi
        done < <(sshd -T 2>/dev/null | awk '/^port / {print $2}' || true)
    fi

    # 3. Listening sshd sockets via ss
    if [[ ${#ports[@]} -eq 0 ]] && command -v ss >/dev/null 2>&1; then
        while IFS= read -r p; do
            if is_valid_port "${p}"; then
                ports+=("${p}")
            fi
        done < <(ss -tlnp 2>/dev/null | awk '/"sshd"/ {print $4}' | sed -E 's/.*:([0-9]+)$/\1/' || true)
    fi

    # Deduplicate and print
    if [[ ${#ports[@]} -gt 0 ]]; then
        printf '%s\n' "${ports[@]}" | sort -nu
    fi
}

detect_ssh_client_ip() {
    local ip=""
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        ip="$(awk '{print $1}' <<< "${SSH_CONNECTION}")"
    elif [[ -n "${SSH_CLIENT:-}" ]]; then
        ip="$(awk '{print $1}' <<< "${SSH_CLIENT}")"
    else
        # Fallback when sudo strips SSH_* env vars
        ip="$(who -m --ips 2>/dev/null | awk '{print $NF}' | tr -d '()' || true)"
        if [[ "${ip}" != *.* && "${ip}" != *:* ]]; then
            ip=""
        fi
    fi
    echo "${ip}"
}

ip_in_trusted_list() {
    local ip="$1"
    local entry bare
    if [[ "${ip}" == *:* ]]; then
        for entry in "${TRUSTED_IPV6[@]+"${TRUSTED_IPV6[@]}"}"; do
            bare="${entry%%/*}"
            if [[ "${bare}" == "${ip}" ]]; then
                return 0
            fi
        done
    else
        for entry in "${TRUSTED_IPV4[@]+"${TRUSTED_IPV4[@]}"}"; do
            bare="${entry%%/*}"
            if [[ "${bare}" == "${ip}" ]]; then
                return 0
            fi
        done
    fi
    return 1
}

preflight_ssh_guard() {
    local client_ip
    client_ip="$(detect_ssh_client_ip)"

    local -a ssh_ports=()
    mapfile -t ssh_ports < <(detect_ssh_ports)

    # Check if current SSH session looks protected
    local missing_ports=()
    local p
    for p in "${ssh_ports[@]+"${ssh_ports[@]}"}"; do
        if ! port_in_spec "${p}" "${HOST_TCP_PORTS}"; then
            missing_ports+=("${p}")
        fi
    done

    if [[ ${#missing_ports[@]} -gt 0 ]]; then
        if [[ -n "${client_ip}" ]] && ip_in_trusted_list "${client_ip}"; then
            warn "Detected SSH port(s) [${missing_ports[*]}] are NOT in HOST_TCP_PORTS, but your current IP (${client_ip}) is in TRUSTED_IPV4/6."
            return 0
        fi

        err "ANTI-LOCKOUT GUARD TRIGGERED!"
        err "Detected SSH listening port(s): ${ssh_ports[*]}"
        err "Missing from HOST_TCP_PORTS ('${HOST_TCP_PORTS}'): ${missing_ports[*]}"
        if [[ -n "${client_ip}" ]]; then
            err "Your current SSH client IP (${client_ip}) is also NOT in TRUSTED_IPV4/6."
        fi
        err "Applying this config could permanently lock you out of SSH!"
        if [[ "${FORCE}" == "true" ]]; then
            warn "Proceeding anyway because --force was specified."
        else
            die "Refusing to apply. Add SSH port(s) to HOST_TCP_PORTS in ${CONFIG_FILE}, or pass --force if intentional."
        fi
    fi

    if [[ -z "${HOST_TCP_PORTS}" && ${#TRUSTED_IPV4[@]} -eq 0 && ${#TRUSTED_IPV6[@]} -eq 0 && ${#TRUSTED_INTERFACES[@]} -eq 0 ]]; then
        err "ANTI-LOCKOUT GUARD TRIGGERED!"
        err "HOST_TCP_PORTS, TRUSTED_IPV4, TRUSTED_IPV6, and TRUSTED_INTERFACES are ALL empty!"
        if [[ "${FORCE}" == "true" ]]; then
            warn "Proceeding anyway because --force was specified."
        else
            die "Refusing to apply an unreachable configuration. Use --force to override."
        fi
    fi
}

# ------------------------------------------------------------------------------
# nftables Ruleset Generation
# ------------------------------------------------------------------------------

render_ruleset() {
    local tcp_elems udp_elems v4_elems v6_elems item
    tcp_elems="$(format_port_elements "${HOST_TCP_PORTS}")"
    udp_elems="$(format_port_elements "${HOST_UDP_PORTS}")"

    v4_elems=""
    if [[ ${#TRUSTED_IPV4[@]} -gt 0 ]]; then
        v4_elems="$(join_by ", " "${TRUSTED_IPV4[@]}")"
    fi

    v6_elems=""
    if [[ ${#TRUSTED_IPV6[@]} -gt 0 ]]; then
        v6_elems="$(join_by ", " "${TRUSTED_IPV6[@]}")"
    fi

    cat <<EOF
#!/usr/sbin/nft -f
# ==============================================================================
# Generated by Do-Stealth v${VERSION}
# Config: ${CONFIG_FILE}
# Mode:   Unified IPv4+IPv6 (inet), Atomic Table Reload, Non-Destructive
# ==============================================================================

# Ensure idempotent atomic replacement of ONLY our own table
table ${TABLE_FAMILY} ${TABLE_NAME}
delete table ${TABLE_FAMILY} ${TABLE_NAME}

table ${TABLE_FAMILY} ${TABLE_NAME} {
    # --- Whitelist Sets ---
    set trusted_v4 {
        type ipv4_addr
        flags interval
        auto-merge
EOF
    if [[ -n "${v4_elems}" ]]; then
        echo "        elements = { ${v4_elems} }"
    fi
    cat <<EOF
    }

    set trusted_v6 {
        type ipv6_addr
        flags interval
        auto-merge
EOF
    if [[ -n "${v6_elems}" ]]; then
        echo "        elements = { ${v6_elems} }"
    fi
    cat <<EOF
    }

    set allowed_tcp_ports {
        type inet_service
        flags interval
        auto-merge
EOF
    if [[ -n "${tcp_elems}" ]]; then
        echo "        elements = { ${tcp_elems} }"
    fi
    cat <<EOF
    }

    set allowed_udp_ports {
        type inet_service
        flags interval
        auto-merge
EOF
    if [[ -n "${udp_elems}" ]]; then
        echo "        elements = { ${udp_elems} }"
    fi
    cat <<EOF
    }

    # --- Dynamic Kernel Trap Blacklists (O(1) Hash, Auto-Expiring) ---
    set blacklist_v4 {
        type ipv4_addr
        size ${BLACKLIST_MAX_SIZE}
        flags dynamic, timeout
        timeout ${BAN_TIME}s
    }

    set blacklist_v6 {
        type ipv6_addr
        size ${BLACKLIST_MAX_SIZE}
        flags dynamic, timeout
        timeout ${BAN_TIME}s
    }

    # ==========================================================================
    # Host INPUT Chain (Zero-Trust Stealth Blackbox)
    # ==========================================================================
    chain input {
        # Priority -10 runs AFTER conntrack (-200) and PREROUTING dstnat (-100),
        # and BEFORE existing iptables/UFW filter chains (0) so closed-port scans
        # are trapped even when an existing INPUT DROP firewall is present.
        type filter hook input priority -10; policy drop;

        # 1. Base Immunity: Loopback, Trusted Tunnel Interfaces & Stateful Return Traffic
        #    Trusted interfaces are evaluated BEFORE 'ct state invalid' so asymmetric
        #    routing over mesh VPNs (e.g. AmneziaWG/WireGuard + babeld) is never dropped.
        iifname "lo" accept
EOF
    for item in "${TRUSTED_INTERFACES[@]+"${TRUSTED_INTERFACES[@]}"}"; do
        echo "        iifname \"${item}\" accept"
    done
    cat <<EOF
        ct state established,related accept
        ct state invalid counter drop

        # 2. Essential Infrastructure Protocols (IPv6 NDP/PMTUD & Optional DHCP)
        icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
EOF

    if [[ "${ALLOW_DHCP}" == "true" ]]; then
        cat <<EOF
        udp sport 67 udp dport 68 accept
        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
EOF
    fi

    cat <<EOF

        # 3. Absolute IP Whitelist (Bypasses blacklist and trap completely)
        ip saddr @trusted_v4 accept
        ip6 saddr @trusted_v6 accept

        # 4. Blacklist Enforcement (Evaluated BEFORE business ports; refreshes ban TTL)
        ip saddr @blacklist_v4 update @blacklist_v4 { ip saddr } counter drop comment "blacklist-drop-v4"
        ip6 saddr @blacklist_v6 update @blacklist_v6 { ip6 saddr } counter drop comment "blacklist-drop-v6"

        # 5. Allowed Host Business Ports
EOF
    if [[ -n "${tcp_elems}" ]]; then
        echo "        tcp dport @allowed_tcp_ports accept"
    fi
    if [[ -n "${udp_elems}" ]]; then
        echo "        udp dport @allowed_udp_ports accept"
    fi

    cat <<EOF

        # 6. Stealth Blackhole Trap (Unsolicited probes -> instant kernel IP ban)
EOF
    if [[ "${TRAP_TCP_SYN}" == "true" ]]; then
        if [[ "${LOG_TRAPS}" == "true" ]]; then
            cat <<EOF
        meta nfproto ipv4 tcp flags & (fin|syn|rst|ack) == syn limit rate 10/minute log prefix "[Do-Stealth TRAP-v4] " level notice
        meta nfproto ipv6 tcp flags & (fin|syn|rst|ack) == syn limit rate 10/minute log prefix "[Do-Stealth TRAP-v6] " level notice
EOF
        fi
        cat <<EOF
        meta nfproto ipv4 tcp flags & (fin|syn|rst|ack) == syn add @blacklist_v4 { ip saddr } counter drop comment "trap-tcp-syn-v4"
        meta nfproto ipv6 tcp flags & (fin|syn|rst|ack) == syn add @blacklist_v6 { ip6 saddr } counter drop comment "trap-tcp-syn-v6"
EOF
    fi

    if [[ "${TRAP_ICMP}" == "true" ]]; then
        if [[ "${LOG_TRAPS}" == "true" ]]; then
            cat <<EOF
        icmp type echo-request limit rate 10/minute log prefix "[Do-Stealth TRAP-ICMPv4] " level notice
        icmpv6 type echo-request limit rate 10/minute log prefix "[Do-Stealth TRAP-ICMPv6] " level notice
EOF
        fi
        cat <<EOF
        icmp type echo-request add @blacklist_v4 { ip saddr } counter drop comment "trap-icmp-v4"
        icmpv6 type echo-request add @blacklist_v6 { ip6 saddr } counter drop comment "trap-icmp-v6"
EOF
    fi

    cat <<EOF

        # 7. Catch-all Silent Drop (UDP probes, Ping sweeps, FIN/NULL/XMAS scans)
        counter drop comment "stealth-drop-other"
    }
EOF

    if [[ "${ENABLE_FORWARD_SYNC}" == "true" ]]; then
        cat <<EOF

    # ==========================================================================
    # Synchronized FORWARD Shield (Docker / Container / Routed Traffic)
    # Uses policy accept so legitimate Docker/VPN forwarding is never broken.
    # Any IP trapped on INPUT is also immediately dropped at the container edge.
    # ==========================================================================
    chain forward {
        type filter hook forward priority -10; policy accept;

        ct state established,related accept
EOF
        for item in "${FORWARD_TRUSTED_INTERFACES[@]+"${FORWARD_TRUSTED_INTERFACES[@]}"}"; do
            echo "        iifname \"${item}\" accept"
        done
        for item in "${TRUSTED_INTERFACES[@]+"${TRUSTED_INTERFACES[@]}"}"; do
            echo "        iifname \"${item}\" accept"
        done
        cat <<EOF
        ip saddr @trusted_v4 accept
        ip6 saddr @trusted_v6 accept

        ip saddr @blacklist_v4 update @blacklist_v4 { ip saddr } counter drop comment "forward-blacklist-drop-v4"
        ip6 saddr @blacklist_v6 update @blacklist_v6 { ip6 saddr } counter drop comment "forward-blacklist-drop-v6"
    }
EOF
    fi

    echo "}"
}

# ------------------------------------------------------------------------------
# Subcommand: init (Semi-Automatic Safe Discovery)
# ------------------------------------------------------------------------------

cmd_init() {
    local target="${CONFIG_FILE}"
    local target_dir
    target_dir="$(dirname "${target}")"

    if [[ -f "${target}" && "${FORCE}" != "true" ]]; then
        warn "Config file already exists: ${target}"
        read -r -p "Overwrite it? [y/N]: " ans || ans="n"
        if [[ ! "${ans}" =~ ^[Yy]$ ]]; then
            info "Aborted. Existing config untouched."
            exit 0
        fi
    fi

    info "Inspecting host network state for safe initial configuration..."

    # Detect SSH ports
    local -a ssh_ports=()
    mapfile -t ssh_ports < <(detect_ssh_ports)
    local detected_ssh_csv="22"
    if [[ ${#ssh_ports[@]} -gt 0 ]]; then
        local IFS=','
        detected_ssh_csv="${ssh_ports[*]}"
    fi

    # Detect current SSH client IP
    local client_ip
    client_ip="$(detect_ssh_client_ip)"

    # Detect default gateways
    local gw_v4 gw_v6
    gw_v4="$(ip -4 route show default 2>/dev/null | awk '/default/ {print $3; exit}' || true)"
    gw_v6="$(ip -6 route show default 2>/dev/null | awk '/default/ {print $3; exit}' || true)"

    # Detect Docker subnets and VPN tunnel interfaces (for review comments)
    local -a docker_subnets=()
    local -a vpn_ifaces=()
    if command -v ip >/dev/null 2>&1; then
        while IFS= read -r cidr; do
            [[ -n "${cidr}" ]] && docker_subnets+=("${cidr}")
        done < <(ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^(docker|br-)/ {print $4}' || true)

        while IFS= read -r iface; do
            [[ -n "${iface}" ]] && vpn_ifaces+=("${iface}")
        done < <(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | awk -F'@' '{print $1}' | grep -E '^(awg|wg|tailscale|tun|zt)' || true)
    fi

    # Detect non-loopback listening TCP/UDP ports (for user review ONLY — NOT auto-exposed!)
    local listening_summary=""
    if command -v ss >/dev/null 2>&1; then
        listening_summary="$(ss -tulnpH 2>/dev/null | awk '
            $5 !~ /^(127\.|\[::1\]|::1)/ {
                proto=$1; addr=$5; proc=$7;
                gsub(/users:\(\("/, "", proc); gsub(/".*/, "", proc);
                if (proc == "") proc = "unknown";
                printf "#   %-5s %-24s (%s)\n", proto, addr, proc
            }' | sort -u || true)"
    fi

    mkdir -p "${target_dir}"

    {
        cat <<EOF
# ==============================================================================
# Do-Stealth v${VERSION} Configuration (Generated on $(date -u '+%Y-%m-%d %H:%M:%S UTC'))
# ==============================================================================
# IMPORTANT: Review every setting below before running:
#   sudo ./do-stealth.sh check
#   sudo ./do-stealth.sh apply
# ==============================================================================

# 1. Absolute Whitelist (Trusted IPs / CIDRs — bypass blacklist & trap)
#    Tip: Adding your static jump-host / VPN subnet prevents accidental lockout.
TRUSTED_IPV4=(
EOF
        if [[ -n "${gw_v4}" ]]; then
            echo "    # \"${gw_v4}/32\"   # Detected IPv4 Default Gateway"
        fi
        if [[ -n "${client_ip}" && "${client_ip}" != *:* ]]; then
            echo "    # \"${client_ip}/32\"   # Detected current SSH client IP (uncomment if static)"
        fi
        local sub
        for sub in "${docker_subnets[@]+"${docker_subnets[@]}"}"; do
            echo "    # \"${sub}\"   # Detected Docker bridge subnet"
        done
        cat <<EOF
)

TRUSTED_IPV6=(
EOF
        if [[ -n "${gw_v6}" && "${gw_v6}" != fe80:* ]]; then
            echo "    # \"${gw_v6}/128\"   # Detected IPv6 Default Gateway"
        fi
        if [[ -n "${client_ip}" && "${client_ip}" == *:* ]]; then
            echo "    # \"${client_ip}/128\"   # Detected current SSH client IPv6 (uncomment if static)"
        fi
        cat <<EOF
)

# Trusted interfaces on HOST INPUT & FORWARD (e.g., "awg*", "wg*", "tailscale0")
# Evaluated BEFORE 'ct state invalid' for full compatibility with mesh routing (e.g. babeld).
TRUSTED_INTERFACES=(
EOF
        local vif
        for vif in "${vpn_ifaces[@]+"${vpn_ifaces[@]}"}"; do
            echo "    # \"${vif}\"   # Detected VPN/tunnel interface (uncomment to trust inner traffic & babeld)"
        done
        cat <<EOF
)

# 2. Allowed Public Host Ports (Comma-separated ports or ranges, e.g. "22,80,443")
#    Only SSH was pre-filled for safety! Add public web/app ports (80, 443, etc.)
#    explicitly. NEVER add internal DB ports (3306, 5432, 6379, etc.).
#
#    Non-loopback listening sockets detected during init (FOR REVIEW ONLY):
EOF
        if [[ -n "${listening_summary}" ]]; then
            echo "${listening_summary}"
        else
            echo "#   (none detected or insufficient privileges)"
        fi
        cat <<EOF
HOST_TCP_PORTS="${detected_ssh_csv}"
HOST_UDP_PORTS=""

# 3. Trap & Ban Policy
#    Tip: Start with BAN_TIME=300 (5 min) while testing on a VPS, then raise to 3600.
BAN_TIME=300
BLACKLIST_MAX_SIZE=65535
TRAP_TCP_SYN=true
TRAP_ICMP=false
LOG_TRAPS=false

# 4. Infrastructure & Docker Compatibility
ALLOW_DHCP=true
ENABLE_FORWARD_SYNC=true
FORWARD_TRUSTED_INTERFACES=("docker*" "br-*" "veth*")

# 5. Safe Mode (Anti-Lockout Rollback Timer in seconds)
ROLLBACK_TIMEOUT=60
EOF
    } > "${target}"

    chmod 600 "${target}" 2>/dev/null || true

    ok "Configuration written to: ${target}"
    echo ""
    info "Detected SSH port(s): ${C_BOLD}${detected_ssh_csv}${C_RESET}"
    [[ -n "${client_ip}" ]] && info "Detected SSH client IP: ${C_BOLD}${client_ip}${C_RESET}"
    [[ -n "${gw_v4}" ]] && info "Detected IPv4 gateway:  ${gw_v4}"
    [[ -n "${gw_v6}" ]] && info "Detected IPv6 gateway:  ${gw_v6}"
    echo ""
    info "Next steps:"
    echo "  1. Edit & review: ${target}  (add 80,443 etc. to HOST_TCP_PORTS if needed)"
    echo "  2. Dry-run check: sudo $0 -c ${target} check"
    echo "  3. Safe apply:    sudo $0 -c ${target} apply"
}

# ------------------------------------------------------------------------------
# Subcommand: render / check
# ------------------------------------------------------------------------------

cmd_render() {
    load_config "${CONFIG_FILE}"
    render_ruleset
}

cmd_check() {
    require_root "check"
    local nft_bin
    nft_bin="$(find_nft)"
    load_config "${CONFIG_FILE}"

    local tmp_nft
    tmp_nft="$(mktemp /tmp/do-stealth-check.XXXXXX.nft)"
    trap 'rm -f "${tmp_nft:-}"; trap - RETURN' RETURN

    render_ruleset > "${tmp_nft}"

    info "Validating generated nftables ruleset with '${nft_bin} -c -f'..."
    if "${nft_bin}" -c -f "${tmp_nft}"; then
        ok "Kernel syntax & compatibility check PASSED!"
    else
        rm -f "${tmp_nft}"
        die "nftables validation FAILED!"
    fi

    echo ""
    info "Pre-flight SSH anti-lockout check:"
    preflight_ssh_guard
    ok "SSH anti-lockout check PASSED!"

    echo ""
    info "Generated nftables ruleset preview:"
    echo "------------------------------------------------------------------------------"
    cat "${tmp_nft}"
    echo "------------------------------------------------------------------------------"
    rm -f "${tmp_nft}"
    trap - RETURN
}

# ------------------------------------------------------------------------------
# Subcommand: apply (With SIGHUP-Proof Rollback Watchdog)
# ------------------------------------------------------------------------------

ROLLBACK_MODE=""
ROLLBACK_UNIT=""
ROLLBACK_PID=""
APPLY_TMP_NFT=""

cancel_rollback_watchdog() {
    if [[ "${ROLLBACK_MODE}" == "systemd" && -n "${ROLLBACK_UNIT}" ]]; then
        systemctl stop "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service" 2>/dev/null || true
        systemctl reset-failed "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service" 2>/dev/null || true
    elif [[ "${ROLLBACK_MODE}" == "nohup" && -n "${ROLLBACK_PID}" ]]; then
        kill "${ROLLBACK_PID}" 2>/dev/null || true
    fi
    ROLLBACK_MODE=""
    ROLLBACK_UNIT=""
    ROLLBACK_PID=""
}

start_rollback_watchdog() {
    local nft_bin="$1"
    local seconds="$2"

    if [[ -d /run/systemd/system ]] && command -v systemd-run >/dev/null 2>&1; then
        ROLLBACK_UNIT="do-stealth-rollback-$$"
        if systemd-run --quiet \
            --unit="${ROLLBACK_UNIT}" \
            --description="Do-Stealth Anti-Lockout Automatic Rollback" \
            --on-active="${seconds}s" \
            --timer-property=AccuracySec=1s \
            "${nft_bin}" delete table "${TABLE_FAMILY}" "${TABLE_NAME}" 2>/dev/null; then
            ROLLBACK_MODE="systemd"
            ok "SIGHUP-proof rollback watchdog armed via systemd timer (${ROLLBACK_UNIT}.timer, ${seconds}s)."
            return 0
        fi
    fi

    # Portable fallback: detached session immune to SSH hangup
    nohup setsid bash -c "sleep '${seconds}'; '${nft_bin}' delete table '${TABLE_FAMILY}' '${TABLE_NAME}' 2>/dev/null" \
        </dev/null >/dev/null 2>&1 &
    ROLLBACK_PID=$!
    disown "${ROLLBACK_PID}" 2>/dev/null || true
    ROLLBACK_MODE="nohup"
    ok "SIGHUP-proof rollback watchdog armed via detached session (PID ${ROLLBACK_PID}, ${seconds}s)."
}

cmd_apply() {
    require_root "apply"
    local nft_bin
    nft_bin="$(find_nft)"
    load_config "${CONFIG_FILE}"

    # 1. Pre-flight SSH lockout check
    preflight_ssh_guard

    # 2. Generate & kernel-validate ruleset BEFORE touching live firewall
    APPLY_TMP_NFT="$(mktemp /tmp/do-stealth-apply.XXXXXX.nft)"
    render_ruleset > "${APPLY_TMP_NFT}"

    info "Validating ruleset against kernel (${nft_bin} -c -f)..."
    if ! "${nft_bin}" -c -f "${APPLY_TMP_NFT}"; then
        rm -f "${APPLY_TMP_NFT}"
        die "Ruleset validation failed. Live firewall was NOT modified."
    fi
    ok "Ruleset validated."

    if [[ "${DRY_RUN}" == "true" ]]; then
        info "--dry-run specified. Printing ruleset without applying:"
        echo "------------------------------------------------------------------------------"
        cat "${APPLY_TMP_NFT}"
        echo "------------------------------------------------------------------------------"
        rm -f "${APPLY_TMP_NFT}"
        exit 0
    fi

    # 3. Non-interactive mode (e.g. automation)
    if [[ "${NO_CONFIRM}" == "true" ]]; then
        "${nft_bin}" -f "${APPLY_TMP_NFT}"
        rm -f "${APPLY_TMP_NFT}"
        ok "Do-Stealth rules applied (non-interactive mode)."
        exit 0
    fi

    # 4. Safe Mode: Arm SIGHUP-proof rollback timer BEFORE applying rules
    local prompt_timeout=$(( ROLLBACK_TIMEOUT > 10 ? ROLLBACK_TIMEOUT - 5 : ROLLBACK_TIMEOUT ))

    rollback_on_interrupt() {
        echo ""
        warn "Interrupted! Rolling back Do-Stealth immediately..."
        cancel_rollback_watchdog
        "${nft_bin}" delete table "${TABLE_FAMILY}" "${TABLE_NAME}" 2>/dev/null || true
        rm -f "${APPLY_TMP_NFT}"
        ok "Rolled back cleanly."
        exit 130
    }
    trap rollback_on_interrupt INT TERM

    start_rollback_watchdog "${nft_bin}" "${ROLLBACK_TIMEOUT}"

    info "Atomically applying 'table ${TABLE_FAMILY} ${TABLE_NAME}'..."
    if ! "${nft_bin}" -f "${APPLY_TMP_NFT}"; then
        cancel_rollback_watchdog
        rm -f "${APPLY_TMP_NFT}"
        die "Failed to apply ruleset."
    fi
    rm -f "${APPLY_TMP_NFT}"

    echo ""
    echo -e "${C_YELLOW}==============================================================================${C_RESET}"
    echo -e "${C_BOLD}Do-Stealth is now ACTIVE in Safe Mode!${C_RESET}"
    echo -e "Automatic rollback will trigger in ${C_BOLD}${ROLLBACK_TIMEOUT} seconds${C_RESET} unless you confirm."
    echo ""
    echo -e "${C_GREEN}IMPORTANT TEST:${C_RESET} Your current SSH session stays open via ESTABLISHED state."
    echo -e "Open a ${C_BOLD}SECOND SSH terminal${C_RESET} right now to verify you can establish a NEW login!"
    echo -e "${C_YELLOW}==============================================================================${C_RESET}"

    local confirm=""
    if read -r -t "${prompt_timeout}" -p "New SSH connection verified? Type 'y' to lock in rules (timeout ${prompt_timeout}s): " confirm; then
        if [[ "${confirm}" =~ ^[Yy]([Ee][Ss])?$ ]]; then
            cancel_rollback_watchdog
            trap - INT TERM
            echo ""
            ok "Rollback watchdog cancelled. Do-Stealth is locked in for this runtime!"
            info "View status anytime:       sudo $0 status"
            info "Disable anytime:           sudo $0 disable"
            info "Make persistent on reboot: sudo $0 -c ${CONFIG_FILE} persist"
            return 0
        fi
    fi

    # Timeout or negative answer -> immediate clean rollback
    trap - INT TERM
    echo ""
    warn "Confirmation not received. Rolling back Do-Stealth immediately..."
    cancel_rollback_watchdog
    "${nft_bin}" delete table "${TABLE_FAMILY}" "${TABLE_NAME}" 2>/dev/null || true
    ok "Rolled back: table '${TABLE_FAMILY} ${TABLE_NAME}' removed. Original firewall untouched."
    exit 1
}

# ------------------------------------------------------------------------------
# Subcommand: status / unban / ban / flush / disable
# ------------------------------------------------------------------------------

table_exists() {
    local nft_bin="$1"
    "${nft_bin}" list table "${TABLE_FAMILY}" "${TABLE_NAME}" >/dev/null 2>&1
}

cmd_status() {
    require_root "status"
    local nft_bin
    nft_bin="$(find_nft)"

    if ! table_exists "${nft_bin}"; then
        warn "Do-Stealth is currently INACTIVE (table '${TABLE_FAMILY} ${TABLE_NAME}' not loaded)."
        if [[ -f "${SYSTEMD_UNIT_FILE}" ]]; then
            info "Systemd unit status: $(systemctl is-enabled "${SYSTEMD_UNIT_NAME}" 2>/dev/null || echo 'unknown')"
        fi
        exit 0
    fi

    ok "Do-Stealth is ACTIVE (table '${TABLE_FAMILY} ${TABLE_NAME}')."
    if [[ -f "${SYSTEMD_UNIT_FILE}" ]]; then
        info "Boot persistence: $(systemctl is-enabled "${SYSTEMD_UNIT_NAME}" 2>/dev/null || echo 'disabled')"
    else
        info "Boot persistence: not installed (runtime only)"
    fi

    echo ""
    echo -e "${C_BOLD}--- Rule Hit Counters ---${C_RESET}"
    "${nft_bin}" list table "${TABLE_FAMILY}" "${TABLE_NAME}" | grep -E 'comment "' || echo "  (no counters matched)"

    echo ""
    echo -e "${C_BOLD}--- Trapped IPv4 Blacklist (@blacklist_v4) ---${C_RESET}"
    "${nft_bin}" list set "${TABLE_FAMILY}" "${TABLE_NAME}" blacklist_v4 | sed 's/^/  /'

    echo ""
    echo -e "${C_BOLD}--- Trapped IPv6 Blacklist (@blacklist_v6) ---${C_RESET}"
    "${nft_bin}" list set "${TABLE_FAMILY}" "${TABLE_NAME}" blacklist_v6 | sed 's/^/  /'
}

cmd_unban() {
    require_root "unban"
    local ip="${1:-}"
    [[ -n "${ip}" ]] || die "Usage: $0 unban <ip-address>"

    local nft_bin set_name
    nft_bin="$(find_nft)"
    table_exists "${nft_bin}" || die "Do-Stealth is not active."

    if [[ "${ip}" == *:* ]]; then
        validate_single_ipv6 "${ip}" || die "Invalid single IPv6 address (no CIDR prefix): ${ip}"
        set_name="blacklist_v6"
    else
        validate_single_ipv4 "${ip}" || die "Invalid single IPv4 address (no CIDR prefix): ${ip}"
        set_name="blacklist_v4"
    fi

    if "${nft_bin}" delete element "${TABLE_FAMILY}" "${TABLE_NAME}" "${set_name}" "{ ${ip} }" 2>/dev/null; then
        ok "Unbanned ${ip} from @${set_name}."
    else
        warn "${ip} was not found in @${set_name}."
    fi
}

cmd_ban() {
    require_root "ban"
    local ip="${1:-}"
    [[ -n "${ip}" ]] || die "Usage: $0 ban <ip-address>"

    local nft_bin set_name
    nft_bin="$(find_nft)"
    table_exists "${nft_bin}" || die "Do-Stealth is not active."

    if [[ "${ip}" == *:* ]]; then
        validate_single_ipv6 "${ip}" || die "Invalid single IPv6 address (no CIDR prefix): ${ip}"
        set_name="blacklist_v6"
    else
        validate_single_ipv4 "${ip}" || die "Invalid single IPv4 address (no CIDR prefix): ${ip}"
        set_name="blacklist_v4"
    fi

    "${nft_bin}" add element "${TABLE_FAMILY}" "${TABLE_NAME}" "${set_name}" "{ ${ip} }"
    ok "Manually banned ${ip} in @${set_name}."
}

cmd_flush() {
    require_root "flush"
    local nft_bin
    nft_bin="$(find_nft)"
    table_exists "${nft_bin}" || die "Do-Stealth is not active."

    "${nft_bin}" flush set "${TABLE_FAMILY}" "${TABLE_NAME}" blacklist_v4
    "${nft_bin}" flush set "${TABLE_FAMILY}" "${TABLE_NAME}" blacklist_v6
    ok "Flushed all trapped IPs from @blacklist_v4 and @blacklist_v6."
}

cmd_disable() {
    require_root "disable"
    local nft_bin
    nft_bin="$(find_nft)"

    if table_exists "${nft_bin}"; then
        "${nft_bin}" delete table "${TABLE_FAMILY}" "${TABLE_NAME}"
        ok "Do-Stealth disabled (table '${TABLE_FAMILY} ${TABLE_NAME}' deleted)."
    else
        info "Do-Stealth was already inactive."
    fi
}

# ------------------------------------------------------------------------------
# Subcommand: persist / unpersist (Systemd Boot Persistence)
# ------------------------------------------------------------------------------

cmd_persist() {
    require_root "persist"
    local nft_bin
    nft_bin="$(find_nft)"
    load_config "${CONFIG_FILE}"
    preflight_ssh_guard

    [[ -d /run/systemd/system ]] || die "systemd is not active on this host. Save '$(basename "$0") render' output to your distro's nftables config instead."

    mkdir -p "${DEFAULT_CONFIG_DIR}"
    local tmp_nft
    tmp_nft="$(mktemp /tmp/do-stealth-persist.XXXXXX.nft)"
    render_ruleset > "${tmp_nft}"

    if ! "${nft_bin}" -c -f "${tmp_nft}"; then
        rm -f "${tmp_nft}"
        die "Ruleset validation failed. Persistence NOT installed."
    fi

    mv "${tmp_nft}" "${PERSIST_RULESET_FILE}"
    chmod 600 "${PERSIST_RULESET_FILE}"

    cat > "${SYSTEMD_UNIT_FILE}" <<EOF
[Unit]
Description=Do-Stealth Zero-Trust Kernel Stealth Firewall
Documentation=https://github.com/starcloudhua/Do-Stealth
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${nft_bin} -f ${PERSIST_RULESET_FILE}
ExecReload=${nft_bin} -f ${PERSIST_RULESET_FILE}
ExecStop=-${nft_bin} delete table ${TABLE_FAMILY} ${TABLE_NAME}

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable "${SYSTEMD_UNIT_NAME}"
    ok "Boot persistence installed: ${SYSTEMD_UNIT_FILE}"
    ok "Saved verified ruleset to:  ${PERSIST_RULESET_FILE}"
    info "Note: Re-run 'sudo $0 persist' whenever you edit ${CONFIG_FILE}."
}

cmd_unpersist() {
    require_root "unpersist"
    if [[ -d /run/systemd/system ]] && [[ -f "${SYSTEMD_UNIT_FILE}" ]]; then
        systemctl disable "${SYSTEMD_UNIT_NAME}" 2>/dev/null || true
        rm -f "${SYSTEMD_UNIT_FILE}"
        systemctl daemon-reload
        ok "Removed systemd persistence unit (${SYSTEMD_UNIT_FILE})."
    else
        info "No systemd persistence unit found."
    fi
    if [[ -f "${PERSIST_RULESET_FILE}" ]]; then
        rm -f "${PERSIST_RULESET_FILE}"
        ok "Removed saved ruleset (${PERSIST_RULESET_FILE})."
    fi
}

# ------------------------------------------------------------------------------
# Help & Argument Parsing
# ------------------------------------------------------------------------------

usage() {
    cat <<EOF
Do-Stealth v${VERSION} — Zero-Trust Kernel Stealth Firewall & Port-Scan Trap (nftables)

Usage:
  $0 [options] <command> [args]

Commands:
  init               Inspect host (SSH, gateways, Docker, listening sockets) and
                     generate a safe config file for manual review
  render             Generate and print the nftables ruleset (no root required)
  check              Validate config, SSH anti-lockout guard, and kernel nft syntax
  apply              Apply ruleset in Safe Mode (with SIGHUP-proof auto-rollback)
  status             Show active state, drop/trap counters, and banned IPs + TTLs
  unban <ip>         Remove an IPv4 or IPv6 address from the kernel blacklist
  ban <ip>           Manually ban an IPv4 or IPv6 address
  flush              Clear all banned IPs while keeping Do-Stealth active
  disable            Immediately remove Do-Stealth table (alias: stop, rollback)
  persist            Save verified ruleset & install systemd service for boot
  unpersist          Remove systemd boot persistence
  help               Show this help message

Options:
  -c, --config PATH  Path to config file (default: ${DEFAULT_CONFIG_FILE})
  --dry-run          For 'apply': validate and print ruleset without applying
  --no-confirm       For 'apply': skip interactive rollback confirmation
  --force            Bypass SSH anti-lockout guard or overwrite config in 'init'
  -v, --version      Show version

Quick Start (Safe VPS Deployment):
  1. sudo $0 init
  2. sudo \${EDITOR:-nano} ${DEFAULT_CONFIG_FILE}
  3. sudo $0 check
  4. sudo $0 apply          # Open a 2nd SSH terminal to test before typing 'y'!
  5. sudo $0 status
  6. sudo $0 persist        # Optional: enable on boot after testing
EOF
}

main() {
    local -a positional=()

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -c|--config)
                [[ $# -ge 2 ]] || die "Option '$1' requires a file path."
                CONFIG_FILE="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --no-confirm)
                NO_CONFIRM=true
                shift
                ;;
            --force)
                FORCE=true
                shift
                ;;
            -v|--version)
                echo "Do-Stealth v${VERSION}"
                exit 0
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            --)
                shift
                positional+=("$@")
                break
                ;;
            -*)
                die "Unknown option: $1 (try '$0 help')"
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done

    local cmd="${positional[0]:-help}"
    case "${cmd}" in
        init)                cmd_init ;;
        render)              cmd_render ;;
        check)               cmd_check ;;
        apply)               cmd_apply ;;
        status)              cmd_status ;;
        unban)               cmd_unban "${positional[1]:-}" ;;
        ban)                 cmd_ban "${positional[1]:-}" ;;
        flush)               cmd_flush ;;
        disable|stop|rollback) cmd_disable ;;
        persist)             cmd_persist ;;
        unpersist)           cmd_unpersist ;;
        help)                usage ;;
        *)                   die "Unknown command: '${cmd}' (try '$0 help')" ;;
    esac
}

main "$@"
