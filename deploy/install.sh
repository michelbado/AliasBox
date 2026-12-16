#!/usr/bin/env bash
# Install or upgrade AliasBox + its Postfix configuration. Safe to re-run: that IS the upgrade path.
#   sudo ./deploy/install.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }

# 1. packages (first install only)
# libsasl2-modules: Postfix needs it to log in at the relay (PLAIN/LOGIN); ca-certificates: to verify the relay's certificate
need=""
for pkg in postfix ripgrep sudo libsasl2-modules ca-certificates; do dpkg -s "$pkg" >/dev/null 2>&1 || need="$need $pkg"; done
if [ -n "$need" ]; then
  echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $need
fi

# 2. build. Either build here (go.mod needs Go 1.26; a Go 1.21 or newer downloads that toolchain by itself, which needs internet access
#    to proxy.golang.org on the first build) or use a binary built elsewhere: put it here as ./aliasbox (CGO_ENABLED=0 go build -trimpath -o aliasbox .)
#    and run this script with ALIASBOX_PREBUILT=1 (it is also used automatically when this host has no Go at all).
if [ "${ALIASBOX_PREBUILT:-}" = 1 ] || { ! command -v go >/dev/null && [ -x ./aliasbox ]; }; then
  [ -x ./aliasbox ] || { echo "ALIASBOX_PREBUILT=1 but ./aliasbox is missing or not executable"; exit 1; }
  echo "using the prebuilt ./aliasbox: $(./aliasbox version)"
else
  command -v go >/dev/null || { echo "Go is needed to build (Go 1.26, or any Go 1.21+ which fetches it), or copy a prebuilt ./aliasbox here and run again"; exit 1; }
  gv=$(go env GOVERSION | sed 's/^go//'); [ "$(printf '%s\n1.21\n' "$gv" | sort -V | head -1)" = 1.21 ] || { echo "Go $gv is too old: 1.21 or newer is needed (it fetches the Go 1.26 toolchain go.mod asks for)"; exit 1; }
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o aliasbox .
fi

# 3. user, directories, config skeleton
id aliasbox &>/dev/null || useradd --system --home /var/lib/aliasbox --shell /usr/sbin/nologin aliasbox
install -d -o aliasbox -g aliasbox -m 750 /var/lib/aliasbox /var/log/aliasbox /var/lib/aliasbox-auth   # the last one stays empty unless SMTP login is on
install -d -o root -g aliasbox -m 2770 /var/log/postfix       # Postfix writes here; AliasBox reads, compresses, expires
install -d -m 750 -g aliasbox /etc/aliasbox
install -d -o aliasbox -g aliasbox -m 750 /etc/aliasbox/tls   # certificates: AliasBox must be able to write here so they can be replaced from the UI
if [ ! -f /etc/aliasbox/aliasbox.env ]; then
  install -m 640 -g aliasbox deploy/aliasbox.env.example /etc/aliasbox/aliasbox.env
  echo ">> edit /etc/aliasbox/aliasbox.env (domains, relay credentials), then run this script again"; exit 0
fi

# 4. service files
install -o root -g root -m 755 deploy/aliasbox-queue /usr/local/sbin/aliasbox-queue   # the only command sudo lets the service run
install -m 440 deploy/aliasbox.sudoers /etc/sudoers.d/aliasbox
visudo -cf /etc/sudoers.d/aliasbox >/dev/null || { rm -f /etc/sudoers.d/aliasbox; echo "sudoers file invalid"; exit 1; }
install -m 644 deploy/aliasbox.service deploy/aliasbox-logs.service deploy/aliasbox-logs.timer /etc/systemd/system/
systemctl daemon-reload

# 5. AliasBox first (Postfix asks it for every recipient), with a database snapshot on upgrades
if systemctl is-active --quiet aliasbox; then
  command -v sqlite3 >/dev/null && sqlite3 /var/lib/aliasbox/aliasbox.db ".backup /var/lib/aliasbox/pre-upgrade-$(date +%F-%H%M).db" || true
  systemctl stop aliasbox      # Postfix defers mail meanwhile (451); nothing is lost
fi
install -m 755 aliasbox /usr/local/bin/aliasbox        # database migrations run automatically at start
systemctl enable --now aliasbox
sleep 1

# 6. Postfix settings from the same env file (idempotent; other settings are left alone)
set -a; . /etc/aliasbox/aliasbox.env; set +a
./deploy/postfix-config.sh
# 6b. SMTP login for sending systems (ALIASBOX_SMTP_AUTH=true): a small auth-only Dovecot of our own. Off: it is stopped and nothing is installed.
if [ "${ALIASBOX_SMTP_AUTH:-false}" = true ] || [ "${ALIASBOX_SMTP_AUTH:-false}" = 1 ]; then
  if ! dpkg -s dovecot-core >/dev/null 2>&1; then
    # keep the stock "dovecot" service (IMAP/POP with default settings) from being started or enabled by the package
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dovecot-core || { rm -f /usr/sbin/policy-rc.d; exit 1; }
    rm -f /usr/sbin/policy-rc.d
    systemctl disable dovecot >/dev/null 2>&1 || true
  fi
  # AliasBox writes the password list into /var/lib/aliasbox-auth with group dovecot (it must be a member), Dovecot reads it
  usermod -aG dovecot aliasbox 2>/dev/null || true
  chgrp dovecot /var/lib/aliasbox-auth && chmod 2750 /var/lib/aliasbox-auth
  ./deploy/dovecot-auth.sh /etc/aliasbox/dovecot-auth.conf
  install -m 644 deploy/aliasbox-auth.service /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable aliasbox-auth >/dev/null
  systemctl restart aliasbox-auth
elif [ -f /etc/systemd/system/aliasbox-auth.service ]; then
  systemctl disable --now aliasbox-auth >/dev/null 2>&1 || true
fi
systemctl enable postfix aliasbox-logs.timer >/dev/null
systemctl restart postfix
systemctl start aliasbox-logs.timer
systemctl --no-pager --lines=0 status aliasbox postfix | grep -E "Active|●" || true
echo
echo "First install: read the one-time admin password with:  journalctl -u aliasbox | grep -A3 'FIRST RUN'"
echo "Then add your sending systems (Sources) and clients in the UI, and point MX of each masking domain at this host."
