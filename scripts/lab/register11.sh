#!/usr/bin/env bash
# Add new stanzas only. Preserve previous rules, ACLs and disabled replay.
set -euo pipefail
app=/opt/splunk/etc/apps/soc_lab
cfg=$app/local/savedsearches.conf
if ! sudo -n grep -q '^\[V11-DET-' "$cfg"; then
  { printf '\n'; sed -n '/^\[V11-DET-01\]/,$p' audit11/savedsearches.conf; } | sudo -n -u splunk tee -a "$cfg" >/dev/null
fi
sudo -n -u splunk -H /opt/splunk/bin/splunk btool check
python3 - <<'PY'
import sys,configparser
sys.path.insert(0,"audit11")
from admin import *
cfg=configparser.ConfigParser(interpolation=None)
cfg.read("audit11/savedsearches.conf")
call("NS/nobody/soc_lab/saved/searches/_reload",{})
for i in range(1,5):
    name=f'V11-DET-0{i}'
    c=entries("NS/nobody/soc_lab/saved/searches/"+name)[0]["content"]
    if c["search"]!=cfg[name]["search"] or c["is_scheduled"]:raise ValueError(name)
    print(name,'search identical, unscheduled')
PY
