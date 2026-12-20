#!/usr/bin/env bash
python3 check_package.py splunk-10.9.0.3-ea9017c935fa-linux-amd64.tgz || exit 1
set -euo pipefail
test ! -e /opt/splunk
if ! getent passwd splunk >/dev/null; then sudo useradd --system --user-group --home-dir /opt/splunk --shell /usr/sbin/nologin splunk; fi
sudo install -d -m 750 -o splunk -g splunk /opt/splunk
sudo -u splunk tar --no-same-owner --no-same-permissions -xzf - -C /opt/splunk --strip-components=1 < splunk-10.9.0.3-ea9017c935fa-linux-amd64.tgz
sudo -u splunk test -x /opt/splunk/bin/splunk
echo EXTRACTED
