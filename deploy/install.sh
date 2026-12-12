#!/usr/bin/env bash
# Install or upgrade AliasBox + its Postfix configuration. Safe to re-run: that IS the upgrade path.
#   sudo ./deploy/install.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
command -v go >/dev/null || { echo "Go (1.24+) is needed to build"; exit 1; }

# 1. packages (first install only)
if ! command -v postconf >/dev/null || ! command -v rg >/dev/null; then
  echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix ripgrep sudo
fi

# 2. build
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o aliasbox .

# 3. user, directories, config skeleton
id aliasbox &>/dev/null || useradd --system --home /var/lib/aliasbox --shell /usr/sbin/nologin aliasbox
install -d -o aliasbox -g aliasbox -m 750 /var/lib/aliasbox /var/log/aliasbox
install -d -o root -g aliasbox -m 2770 /var/log/postfix       # Postfix writes here; AliasBox reads, compresses, expires
install -d -m 750 -g aliasbox /etc/aliasbox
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
systemctl enable postfix aliasbox-logs.timer >/dev/null
systemctl restart postfix
systemctl start aliasbox-logs.timer
systemctl --no-pager --lines=0 status aliasbox postfix | grep -E "Active|●" || true
echo
echo "First install: read the one-time admin password with:  journalctl -u aliasbox | grep -A3 'FIRST RUN'"
echo "Then add your sending platforms (Sources) and clients in the UI, and point MX of each masking domain at this host."
