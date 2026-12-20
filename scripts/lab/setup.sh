#!/usr/bin/env bash
set -euo pipefail
umask 077
E=/opt/splunk/etc
sudo test ! -f "$E/passwd"
sudo test ! -e "$E/splunk-launch.conf"
sudo install -d -m 700 -o splunk -g splunk "$E/auth/lab"
for f in ca.crt server.pem server.key server.crt; do
 sudo install -m 600 -o splunk -g splunk pki/$f "$E/auth/lab/$f"
done
sudo -u splunk cp "$E/splunk-launch.conf.default" "$E/splunk-launch.conf"
printf '\nSPLUNK_BINDIP=192.168.238.20\nSPLUNK_OS_USER=splunk\n' | sudo -u splunk tee -a "$E/splunk-launch.conf" >/dev/null
cat <<EOF | sudo -u splunk tee "$E/system/local/web.conf" >/dev/null
[settings]
httpport = 8000
mgmtHostPort = 192.168.238.20:8089
server.socket_host = 192.168.238.20
enableSplunkWebSSL = true
privKeyPath = $E/auth/lab/server.key
serverCert = $E/auth/lab/server.crt
EOF
cat <<EOF | sudo -u splunk tee "$E/system/local/server.conf" >/dev/null
[general]
serverName = soc-lab
[sslConfig]
enableSplunkdSSL = true
serverCert = $E/auth/lab/server.pem
sslPassword =
sslRootCAPath = $E/auth/lab/ca.crt
EOF
{ printf '[user_info]\nUSERNAME = admin\nPASSWORD = '; cat pki/admin.secret; } | sudo -u splunk tee "$E/system/local/user-seed.conf" >/dev/null
sudo chmod 600 "$E/system/local/user-seed.conf"
sudo test ! -e "$E/apps/soc_lab"
sudo cp -r lab/splunk_app "$E/apps/soc_lab"
sudo chown -R splunk:splunk "$E/apps/soc_lab"
echo READY
