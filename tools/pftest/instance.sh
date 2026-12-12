#!/usr/bin/env bash
# Private, throw-away Postfix instance for tests (does not touch /etc/postfix or port 25).
#   instance.sh start <dir> <smtp_port>     (needs ALIASBOX_* env, see deploy/postfix-config.sh)
#   instance.sh stop  <dir>
set -euo pipefail
cmd=$1; T=$(realpath -m "$2")
case $cmd in
stop) postfix -c "$T/etc" stop >/dev/null 2>&1 || true; exit 0;;
start) PORT=$3;;
*) echo usage; exit 2;;
esac
mkdir -p "$T"/{etc,queue,data,log}
chmod 755 "$T" "$T/etc" "$T/queue" "$T/log"
# master.cf: our own port, no chroot (private queue dir)
awk -v port="$PORT" '
  /^[#[:space:]]/ || NF==0 {print; next}
  $1=="smtp" && $2=="inet" { print "127.0.0.1:" port " inet n - n - - smtpd"; next }
  NF>=8 && $5=="y" { $5="n" } {print}' /etc/postfix/master.cf > "$T/etc/master.cf"
cat > "$T/etc/main.cf" <<CF
queue_directory = $T/queue
config_directory = $T/etc
data_directory = $T/data
mail_owner = postfix
setgid_group = postdrop
CF
chown postfix:postfix "$T/data"
SCRIPT_DIR=$(dirname "$(realpath "$0")")
"$SCRIPT_DIR/../../deploy/postfix-config.sh" "$T/etc" >/dev/null
postfix -c "$T/etc" check 2>&1 | grep -v "^postfix/postfix-script: warning: not owned by" || true
postfix -c "$T/etc" start 2>&1 | grep -v "^postfix/postfix-script: starting" || true
sleep 1.5
echo "postfix instance up in $T on 127.0.0.1:$PORT"
