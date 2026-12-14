#!/usr/bin/env bash
# Builds a throw-away Debian root file system with another Dovecot version, so that deploy/dovecot-auth.sh and the SMTP login can be
# tested against it (Debian 12 "bookworm" ships Dovecot 2.3, Debian 13 "trixie" 2.4). Nothing on this host is changed except the directory.
#   sudo tools/pftest/mkdovecotroot.sh bookworm [/var/tmp/dovecot-bookworm]      then:  AUTH_DOVECOT_CHROOT=/var/tmp/dovecot-bookworm sudo python3 tools/pftest/auth.py
# Needs debootstrap. mknod and mount are not available in every container, so auth.py emulates /dev/urandom there with a fifo.
set -euo pipefail
REL=${1:?usage: mkdovecotroot.sh bookworm|bullseye|trixie [dir]}; DIR=${2:-/var/tmp/dovecot-$REL}
command -v debootstrap >/dev/null || { echo "install debootstrap first" >&2; exit 2; }
[ -d "$DIR/usr" ] || debootstrap --variant=minbase "$REL" "$DIR" http://deb.debian.org/debian
printf '#!/bin/sh\nexit 101\n' > "$DIR/usr/sbin/policy-rc.d"; chmod +x "$DIR/usr/sbin/policy-rc.d"    # never start a service inside it
chroot "$DIR" env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dovecot-core
echo "Dovecot $(chroot "$DIR" dovecot --version) is in $DIR"
