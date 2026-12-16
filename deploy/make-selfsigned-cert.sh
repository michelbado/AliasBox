#!/usr/bin/env bash
# Self-signed certificate for LABS and first tests only (sending systems usually do not verify the certificate of the
# gateway they send to, but production should use a certificate from your CA or Let's Encrypt).
#   sudo ./deploy/make-selfsigned-cert.sh <host name> [directory, default /etc/aliasbox/tls]
# Writes <dir>/fullchain.pem and <dir>/privkey.pem (key readable by root only). Use them for ALIASBOX_SMTP_TLS_CERT /
# ALIASBOX_SMTP_TLS_KEY (Postfix) and/or ALIASBOX_HTTP_CERT / ALIASBOX_HTTP_KEY (web UI and API).
set -euo pipefail
host="${1:?usage: make-selfsigned-cert.sh <host name> [directory]}"
dir="${2:-/etc/aliasbox/tls}"
umask 077
install -d -m 750 "$dir"
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
  -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" 2>/dev/null
chmod 600 "$dir/privkey.pem"; chmod 644 "$dir/fullchain.pem"
if id aliasbox >/dev/null 2>&1; then chown -R aliasbox:aliasbox "$dir"; fi   # so the Certificates page can replace them later
echo "wrote $dir/fullchain.pem and $dir/privkey.pem (self-signed, valid 825 days)"
