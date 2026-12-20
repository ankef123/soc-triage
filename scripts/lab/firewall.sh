#!/usr/bin/env bash
# Explicit owner approval required. No flush, no edits to unrelated tables.
set -euo pipefail
test "${1:-}" = "--approved"
ip -4 addr show dev ens34 | grep -q '192.168.238.20/24'
umask 077
cat > soc-lab.nft <<'NFT'
table inet soc_lab {
 chain input {
   type filter hook input priority -10; policy accept;
   iifname "lo" accept
   tcp dport 5432 counter drop
   iifname "ens34" ip saddr 192.168.238.1 ip daddr 192.168.238.20 tcp dport {8000,8089} counter accept
   tcp dport {8000,8089} counter drop
 }
}
NFT
cat > soc-lab-filter.service <<'UNIT'
[Unit]
Description=Limit SOC lab database and Splunk listeners
After=nftables.service
Before=Splunkd.service
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/soc-lab.nft
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
sudo nft -c -f soc-lab.nft
if sudo test -e /etc/soc-lab.nft; then
 sudo cmp soc-lab.nft /etc/soc-lab.nft
 sudo cmp soc-lab-filter.service /etc/systemd/system/soc-lab-filter.service
 systemctl is-active soc-lab-filter
 exit
fi
sudo test ! -e /etc/systemd/system/soc-lab-filter.service
if sudo nft list table inet soc_lab >/dev/null 2>&1; then exit 2; fi
sudo install -m 600 soc-lab.nft /etc/soc-lab.nft
sudo install -m 644 soc-lab-filter.service /etc/systemd/system/soc-lab-filter.service
sudo systemctl daemon-reload
sudo systemctl enable --now soc-lab-filter
sudo nft list table inet soc_lab
