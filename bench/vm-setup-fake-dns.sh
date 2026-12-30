#!/usr/bin/env bash
# Helper for a disposable Debian 13 VM to route ALL benchmarked tools (including the
# installed release `buttersauce-vault` .deb, `srt`, and `nono`) identically via VM DNS
# + port 443 + system CA while blocking non-test external egress.
#
# Usage (inside a disposable Debian 13 VM as root):
#   sudo bash bench/vm-setup-fake-dns.sh install /path/to/ca.pem [--block-egress] [--fake-ip 10.200.0.2] [--veth-if bsv-veth0]
#   sudo bash bench/vm-setup-fake-dns.sh remove
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: bench/vm-setup-fake-dns.sh must run as root." >&2
  exit 1
fi

ACTION="${1:-}"
shift || true

CA_PEM=""
BLOCK_EGRESS=0
FAKE_IP="127.0.0.1"
VETH_IF=""
if [[ "$ACTION" == "install" ]]; then
  CA_PEM="${1:-}"
  shift || true
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --block-egress) BLOCK_EGRESS=1; shift ;;
      --fake-ip) FAKE_IP="${2:?missing IP for --fake-ip}"; shift 2 ;;
      --veth-if) VETH_IF="${2:?missing ifname for --veth-if}"; shift 2 ;;
      *) echo "ERROR: unknown option: $1" >&2; exit 1 ;;
    esac
  done
fi

MARKER="# bsv-bench-vm-dns"
CA_DEST="/usr/local/share/ca-certificates/bsv-bench-local-ca.crt"
BSV_EXTRA_CA="/etc/buttersauce-vault/extra-ca.pem"
IPT_COMMENT="bsv-bench-block-egress"
NFT_TABLE="bsv_bench_egress"

install_egress_block() {
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE" 2>/dev/null || true
    local veth_rule=""
    if [[ -n "$VETH_IF" ]]; then
      veth_rule="    oifname \"$VETH_IF\" ip daddr $FAKE_IP accept"
    fi
    nft -f - <<EOF
table inet $NFT_TABLE {
  chain output {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
$veth_rule
    ct state established,related accept
    reject with icmpx type admin-prohibited
  }
}
EOF
    echo "Blocked non-test external egress via nftables (table inet $NFT_TABLE; allowed lo${VETH_IF:+ + $VETH_IF->$FAKE_IP})."
    return 0
  fi
  if command -v iptables >/dev/null 2>&1; then
    if [[ -n "$VETH_IF" ]]; then
      iptables -I OUTPUT 1 -o "$VETH_IF" -d "$FAKE_IP" -m comment --comment "$IPT_COMMENT" -j ACCEPT
    fi
    iptables -I OUTPUT 2 ! -o lo -m conntrack --ctstate NEW -m comment --comment "$IPT_COMMENT" -j REJECT
    if command -v ip6tables >/dev/null 2>&1; then
      ip6tables -I OUTPUT 1 ! -o lo -m conntrack --ctstate NEW -m comment --comment "$IPT_COMMENT" -j REJECT
    fi
    echo "Blocked non-test external egress via iptables/ip6tables."
    return 0
  fi
  echo "ERROR: --block-egress requested, but neither nft nor iptables is installed." >&2
  exit 1
}

remove_egress_block() {
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE" 2>/dev/null || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    while iptables -D OUTPUT ! -o lo -m conntrack --ctstate NEW -m comment --comment "$IPT_COMMENT" -j REJECT 2>/dev/null; do :; done
    while iptables -D OUTPUT ! -o lo -m comment --comment "$IPT_COMMENT" -j REJECT 2>/dev/null; do :; done
    while iptables -S OUTPUT 2>/dev/null | grep -q "$IPT_COMMENT"; do
      local rule
      rule="$(iptables -S OUTPUT | grep "$IPT_COMMENT" | head -n 1 | sed 's/^-A /-D /')"
      # shellcheck disable=SC2086
      iptables $rule 2>/dev/null || break
    done
  fi
  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -D OUTPUT ! -o lo -m conntrack --ctstate NEW -m comment --comment "$IPT_COMMENT" -j REJECT 2>/dev/null; do :; done
    while ip6tables -D OUTPUT ! -o lo -m comment --comment "$IPT_COMMENT" -j REJECT 2>/dev/null; do :; done
  fi
}

case "$ACTION" in
  install)
    if [[ -z "$CA_PEM" || ! -f "$CA_PEM" ]]; then
      echo "Usage: sudo bash bench/vm-setup-fake-dns.sh install /path/to/ca.pem [--block-egress] [--fake-ip IP] [--veth-if IF]" >&2
      exit 1
    fi
    grep -v "$MARKER" /etc/hosts > /etc/hosts.bsv-bench.tmp
    printf '%s api.github.com github.com registry.npmjs.org evil.example.test %s\n' "$FAKE_IP" "$MARKER" >> /etc/hosts.bsv-bench.tmp
    mv /etc/hosts.bsv-bench.tmp /etc/hosts

    # 1. Install into OS system trust store (for baseline, srt, nono, git, curl, gh, npm)
    cp "$CA_PEM" "$CA_DEST"
    chmod 0644 "$CA_DEST"
    update-ca-certificates

    # 2. Install into root-owned /etc/buttersauce-vault/extra-ca.pem (for release .deb bsv)
    mkdir -p /etc/buttersauce-vault
    chown root:root /etc/buttersauce-vault
    chmod 0755 /etc/buttersauce-vault
    cp "$CA_PEM" "$BSV_EXTRA_CA"
    chown root:root "$BSV_EXTRA_CA"
    chmod 0644 "$BSV_EXTRA_CA"

    # 3. Optional hard external-egress firewall block (keep established SSH alive)
    if [[ "$BLOCK_EGRESS" -eq 1 ]]; then
      install_egress_block
    fi
    echo "Installed VM DNS entries ($FAKE_IP), system CA ($CA_DEST), and bsv extra CA ($BSV_EXTRA_CA)."
    ;;
  remove)
    grep -v "$MARKER" /etc/hosts > /etc/hosts.bsv-bench.tmp
    mv /etc/hosts.bsv-bench.tmp /etc/hosts
    rm -f "$CA_DEST" "$BSV_EXTRA_CA"
    update-ca-certificates
    remove_egress_block
    echo "Removed VM DNS entries, system CA, bsv extra CA, and any egress block rules."
    ;;
  *)
    echo "Usage: sudo bash bench/vm-setup-fake-dns.sh <install /path/to/ca.pem [--block-egress] [--fake-ip IP] [--veth-if IF] | remove>" >&2
    exit 1
    ;;
esac
