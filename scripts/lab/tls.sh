#!/usr/bin/env bash
set -euo pipefail
umask 077
ip=192.168.238.20
test "$(id -un)" = socadmin
test ! -e pki
mkdir pki
cd pki
openssl req -x509 -newkey rsa:3072 -nodes -days 730 -subj '/CN=SOC Lab Private CA' -keyout ca.key -out ca.crt -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -new -newkey rsa:3072 -nodes -keyout server.key -out server.csr -subj "/CN=soc-lab" 2>/dev/null
printf 'subjectAltName=IP:%s,DNS:soc-lab,DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n' "$ip" > ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile ext -out server.crt
openssl verify -CAfile ca.crt -verify_ip "$ip" server.crt
cat server.crt server.key ca.crt > server.pem
openssl x509 -in ca.crt -noout -fingerprint -sha256
openssl rand -base64 36 > admin.secret
openssl rand -base64 36 > reader.secret
