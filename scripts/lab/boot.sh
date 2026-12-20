#!/usr/bin/env bash
set -e
if systemctl is-enabled --quiet Splunkd 2>/dev/null; then systemctl is-active Splunkd; exit; fi
test "${1:-}" = "--approved"
sudo -u splunk -H /opt/splunk/bin/splunk stop
sudo /opt/splunk/bin/splunk enable boot-start -systemd-managed 1 -user splunk -group splunk
sudo systemctl start Splunkd
systemctl is-active Splunkd
systemctl is-enabled Splunkd
