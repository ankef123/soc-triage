#!/usr/bin/env bash
set -euo pipefail
date -u
cat /proc/sys/kernel/random/boot_id
uptime -s
ip -br -4 a
ip -4 route
systemctl is-active ssh Splunkd soc-lab-filter
systemctl is-enabled Splunkd soc-lab-filter
systemctl show Splunkd -p User -p MainPID -p ActiveEnterTimestamp
sudo -n nft list table inet soc_lab
ss -ltn | grep -E ':(22|8000|8089|5432) '
sudo -n -u splunk -H /opt/splunk/bin/splunk btool check
sudo -n -u splunk -H /opt/splunk/bin/splunk btool savedsearches list LAB5-MULTI |grep -E '^action.webhook |^disabled|^enableSched'
python3 audit11/admin.py inventory
python3 audit11/admin.py account
python3 - <<'PY'
import sys,socket
sys.path.insert(0,"audit11")
from admin import *
socket.create_connection(("127.0.0.1",5432),timeout=3).close()
print('loopback TCP 5432 OK')
print("KV",entries("/kvstore/status")[0]["content"]["current"]["status"])
for item in entries("NS/nobody/soc_lab/saved/searches?count=0"):
    if item["name"].startswith(("DET-","V11-DET-","LAB5-")):
        print(item["name"],"scheduled",item["content"]["is_scheduled"],"webhook",item["content"].get("action.webhook","0"))
PY
sudo -n -u splunk sha256sum /opt/splunk/etc/apps/soc_lab/lookups/{users,soc_lab_assets,trusted_networks,approved_activity,ti_snapshot,source_coverage,lab11_scope}.csv
stat -c '%a %U' review
date -u
