#!/usr/bin/env bash
# Applies AliasBox's Postfix settings (idempotent). Reads the same ALIASBOX_* variables as the service.
#   set -a; . /etc/aliasbox/aliasbox.env; set +a; sudo -E ./deploy/postfix-config.sh [postfix_config_dir]
# Settings are applied with "postconf -e", so any other Postfix settings you have are left alone.
set -euo pipefail
CD="${1:-${ALIASBOX_POSTFIX_CONFIG_DIR:-/etc/postfix}}"
PC=(postconf -c "$CD")

: "${ALIASBOX_DOMAINS:?set ALIASBOX_DOMAINS}"
: "${ALIASBOX_HOSTNAME:?set ALIASBOX_HOSTNAME}"
: "${ALIASBOX_ENVELOPE_FROM:?set ALIASBOX_ENVELOPE_FROM}"
: "${ALIASBOX_RELAY_HOST:?set ALIASBOX_RELAY_HOST (host:port)}"
MAP="${ALIASBOX_MAP_ADDR:-127.0.0.1:9001}"
POL="${ALIASBOX_POLICY_ADDR:-127.0.0.1:9002}"
MAILLOG="${ALIASBOX_MAIL_LOG:-/var/log/postfix/mail.log}"
RELAY_TLS="${ALIASBOX_RELAY_TLS:-verify}"      # verify (default: encrypted AND the relay certificate is checked) | encrypt (encrypted, certificate NOT checked) | none (dev only)
DOMAINS_SP="${ALIASBOX_DOMAINS//,/ }"
RELAYHOST="[${ALIASBOX_RELAY_HOST%:*}]:${ALIASBOX_RELAY_HOST##*:}"
# Implicit TLS ("SMTPS", usually port 465: the connection is encrypted from the first byte) instead of STARTTLS (587/2525).
# Automatic for port 465; force with ALIASBOX_RELAY_TLS_WRAPPER=yes|no for providers that use another port.
RELAY_PORT="${ALIASBOX_RELAY_HOST##*:}"
if [ -z "${ALIASBOX_RELAY_TLS_WRAPPER:-}" ]; then [ "$RELAY_PORT" = "465" ] && WRAPPER=yes || WRAPPER=no; else WRAPPER="$ALIASBOX_RELAY_TLS_WRAPPER"; fi
case "$WRAPPER" in yes|no) ;; *) echo "ALIASBOX_RELAY_TLS_WRAPPER must be yes or no" >&2; exit 2;; esac
[ "$RELAY_TLS" = none ] && WRAPPER=no

apply() { "${PC[@]}" -e "$@"; }
fail() { echo "$*" >&2; exit 2; }

# --- inbound TLS: sending systems -> AliasBox on port 25 (STARTTLS) ---
#   ALIASBOX_SMTP_TLS_CERT / ALIASBOX_SMTP_TLS_KEY   PEM files (certificate chain, private key; readable by root)
#   ALIASBOX_SMTP_TLS = none | may | encrypt         default: may when a certificate is configured, otherwise none
#       may      offer STARTTLS; sending systems that cannot use TLS can still connect in clear
#       encrypt  require STARTTLS: a sending system that does not use TLS is refused (530)
#   ALIASBOX_SMTP_TLS_MIN = TLSv1.2 (default) | TLSv1.3 | TLSv1.1 | TLSv1   oldest protocol accepted
IN_CERT="${ALIASBOX_SMTP_TLS_CERT:-}"; IN_KEY="${ALIASBOX_SMTP_TLS_KEY:-}"; IN_MIN="${ALIASBOX_SMTP_TLS_MIN:-TLSv1.2}"
IN_MODE="${ALIASBOX_SMTP_TLS:-}"
if [ -z "$IN_MODE" ]; then [ -n "$IN_CERT" ] && IN_MODE=may || IN_MODE=none; fi
case "$IN_MODE" in none|may|encrypt) ;; *) fail "ALIASBOX_SMTP_TLS must be none, may or encrypt";; esac
case "$IN_MIN" in TLSv1|TLSv1.1|TLSv1.2|TLSv1.3) ;; *) fail "ALIASBOX_SMTP_TLS_MIN must be TLSv1, TLSv1.1, TLSv1.2 or TLSv1.3";; esac

# --- implicit TLS ("SSL on connect", usually port 465) for inbound mail: a second listener that is TLS from the first byte ---
#   ALIASBOX_SMTPS_PORT = 465 | host:port   (empty = off)  e.g. 465, or 127.0.0.1:2465 for a private listener
# Always strict (there is no clear-text phase), independent of ALIASBOX_SMTP_TLS (which only controls port 25), and it follows
# the post-quantum policy below. Needs ALIASBOX_SMTP_TLS_CERT and ALIASBOX_SMTP_TLS_KEY.
SMTPS="${ALIASBOX_SMTPS_PORT:-}"
if [ -n "$SMTPS" ]; then
  [[ "$SMTPS" =~ ^([A-Za-z0-9.-]+:)?[0-9]+$ ]] || fail "ALIASBOX_SMTPS_PORT must be a port (465) or host:port (127.0.0.1:2465)"
  [ -n "$IN_CERT" ] && [ -n "$IN_KEY" ] || fail "ALIASBOX_SMTPS_PORT needs ALIASBOX_SMTP_TLS_CERT and ALIASBOX_SMTP_TLS_KEY"
  [ -r "$IN_CERT" ] || fail "cannot read ALIASBOX_SMTP_TLS_CERT ($IN_CERT)"
  [ -r "$IN_KEY" ] || fail "cannot read ALIASBOX_SMTP_TLS_KEY ($IN_KEY)"
fi
TLS_ANY=no; { [ "$IN_MODE" != none ] || [ -n "$SMTPS" ]; } && TLS_ANY=yes   # is there any inbound TLS at all?

# --- post-quantum key exchange (ML-KEM hybrid, e.g. X25519MLKEM768) for INBOUND TLS ---
#   ALIASBOX_SMTP_TLS_PQ = auto (default) | off | prefer | require
#       auto     prefer when inbound TLS is on AND this host's OpenSSL supports ML-KEM (3.5 or newer), otherwise off
#       prefer   offer the hybrid first; clients without it still connect with classical key exchange
#       require  hybrid only (TLS 1.3): a client without ML-KEM cannot connect. Needs ALIASBOX_SMTP_TLS=encrypt, otherwise a
#                client that fails the handshake could simply continue in clear text
# Applied as a per-service override on the inbound smtpd listeners in master.cf, so the connection to the relay keeps
# Postfix's defaults (a relay without ML-KEM support must keep working). It covers the key exchange only: certificates stay RSA/ECDSA.
openssl_has_mlkem() { command -v openssl >/dev/null 2>&1 && openssl list -tls1_3 -tls-groups 2>/dev/null | tr ':' '\n' | grep -qx 'X25519MLKEM768'; }
PQ="${ALIASBOX_SMTP_TLS_PQ:-auto}"
case "$PQ" in auto|off|prefer|require) ;; *) fail "ALIASBOX_SMTP_TLS_PQ must be auto, off, prefer or require";; esac
if [ "$PQ" = auto ]; then
  if [ "$TLS_ANY" = yes ] && openssl_has_mlkem; then PQ=prefer; else PQ=off; fi
fi
if [ "$PQ" != off ]; then
  [ "$TLS_ANY" = yes ] || fail "ALIASBOX_SMTP_TLS_PQ=$PQ needs inbound TLS: set ALIASBOX_SMTP_TLS_CERT and ALIASBOX_SMTP_TLS_KEY"
  openssl_has_mlkem || fail "ALIASBOX_SMTP_TLS_PQ=$PQ needs OpenSSL 3.5 or newer (ML-KEM); this host has: $(openssl version 2>/dev/null || echo 'no openssl')"
fi
if [ "$PQ" = require ]; then
  [ "$IN_MODE" = encrypt ] || fail "ALIASBOX_SMTP_TLS_PQ=require needs ALIASBOX_SMTP_TLS=encrypt (with 'may' a client without ML-KEM would simply continue in clear text)"
  [ -z "${ALIASBOX_SMTP_TLS_MIN:-}" ] || [ "$ALIASBOX_SMTP_TLS_MIN" = TLSv1.3 ] || fail "ALIASBOX_SMTP_TLS_PQ=require is TLS 1.3 only: remove ALIASBOX_SMTP_TLS_MIN=$ALIASBOX_SMTP_TLS_MIN"
  IN_MIN=TLSv1.3
fi
if [ "$IN_MODE" != none ]; then
  [ -n "$IN_CERT" ] && [ -n "$IN_KEY" ] || fail "ALIASBOX_SMTP_TLS=$IN_MODE needs ALIASBOX_SMTP_TLS_CERT and ALIASBOX_SMTP_TLS_KEY"
  [ -r "$IN_CERT" ] || fail "cannot read ALIASBOX_SMTP_TLS_CERT ($IN_CERT)"
  [ -r "$IN_KEY" ] || fail "cannot read ALIASBOX_SMTP_TLS_KEY ($IN_KEY)"
fi

# Failure notices (Postfix tells the envelope sender that a recipient was refused for good): the sender is always ALIASBOX_ENVELOPE_FROM,
# never the sending system. ALIASBOX_BOUNCE_DELIVERY decides where the notice goes:
#   discard (default)  nowhere: no relay traffic, nothing to loop, and the notice (which quotes the real address) is not stored anywhere;
#                      the failure stays visible in the Postfix log, the Bounces page, the dashboard counters and log search
#   mailbox            delivered through the relay to ALIASBOX_ENVELOPE_FROM, which must then be a mailbox somebody reads
BOUNCE_DELIVERY=${ALIASBOX_BOUNCE_DELIVERY:-discard}
case "$BOUNCE_DELIVERY" in discard|mailbox) ;; *) fail "ALIASBOX_BOUNCE_DELIVERY must be discard or mailbox";; esac
TRANSPORTS="inline:{ { discard.aliasbox.invalid = discard: } }"
if [ "$BOUNCE_DELIVERY" = discard ]; then
  TRANSPORTS="inline:{ { discard.aliasbox.invalid = discard: } { $ALIASBOX_ENVELOPE_FROM = discard: } }"
fi

# Bursts (events and news send many notifications at once) and relay refusals:
#  - all relay connections open at once instead of ramping up, so a burst drains at full speed;
#  - a temporary refusal (4xx: renewing quota, rate limit) is retried after RETRY_MIN (default 60 s, Postfix's
#    own default is 5 minutes) and backs off to at most RETRY_MAX (default 10 minutes, Postfix: over an hour);
#  - the queue stops accepting mail while less than QUEUE_MINFREE bytes of disk remain: senders get a temporary
#    refusal and retry, instead of the disk filling up and the whole host failing.
CONC=${ALIASBOX_RELAY_CONCURRENCY:-20}
RETRY_MIN=${ALIASBOX_RETRY_MIN:-60s}
RETRY_MAX=${ALIASBOX_RETRY_MAX:-600s}
MSGMAX=${ALIASBOX_MAX_MSG_BYTES:-26214400}
QUEUE_MINFREE=${ALIASBOX_QUEUE_MINFREE:-$(( MSGMAX * 4 > 536870912 ? MSGMAX * 4 : 536870912 ))}
case "$CONC" in ''|*[!0-9]*|0) fail "ALIASBOX_RELAY_CONCURRENCY must be a positive number";; esac
for v in "$RETRY_MIN" "$RETRY_MAX"; do
  case "$v" in [1-9]*[smh]) ;; *) fail "ALIASBOX_RETRY_MIN/MAX must look like 60s, 10m or 1h (got $v)";; esac
done
case "$QUEUE_MINFREE" in ''|*[!0-9]*) fail "ALIASBOX_QUEUE_MINFREE must be a number of bytes";; esac
apply "compatibility_level=3.6" \
      "myhostname=$ALIASBOX_HOSTNAME" \
      "alias_maps=" "alias_database=" "local_recipient_maps=" \
      "mydestination=" \
      "mynetworks=127.0.0.0/8" \
      "inet_interfaces=${ALIASBOX_SMTP_INTERFACES:-all}" \
      "smtpd_banner=\$myhostname ESMTP" \
      "disable_vrfy_command=yes" \
      "smtpd_delay_reject=no" \
      "message_size_limit=${ALIASBOX_MAX_MSG_BYTES:-26214400}" \
      "smtpd_client_connection_count_limit=${ALIASBOX_SMTP_CLIENT_CONNS:-50}" \
      "default_process_limit=${ALIASBOX_SMTP_PROCESS_LIMIT:-200}" \
      "maximal_queue_lifetime=${ALIASBOX_QUEUE_LIFETIME:-1d}" \
      "bounce_queue_lifetime=${ALIASBOX_QUEUE_LIFETIME:-1d}" \
      "queue_minfree=$QUEUE_MINFREE"

if [ "$IN_MODE" = none ]; then
  apply "smtpd_tls_security_level=none"
else
  apply "smtpd_tls_security_level=$IN_MODE" \
        "smtpd_tls_cert_file=$IN_CERT" \
        "smtpd_tls_key_file=$IN_KEY" \
        "smtpd_tls_protocols=>=$IN_MIN" \
        "smtpd_tls_mandatory_protocols=>=$IN_MIN" \
        "smtpd_tls_loglevel=1"
fi

# the implicit-TLS listener: remove stale ones (the port was changed or cleared), then create or refresh the wanted one
stale=()
while read -r svc type _ _ _ _ _ cmd _; do
  [ "$type" = inet ] && [ "$cmd" = smtpd ] && [ "$svc" != "$SMTPS" ] || continue
  "${PC[@]}" -P "$svc/inet/smtpd_tls_wrappermode" 2>/dev/null | grep -q ' = yes$' && stale+=("$svc")
done < <("${PC[@]}" -M)
for svc in "${stale[@]}"; do "${PC[@]}" -M -X "$svc/inet"; done
if [ -n "$SMTPS" ]; then
  "${PC[@]}" -M "$SMTPS/inet=$SMTPS inet n - n - - smtpd"
  "${PC[@]}" -P "$SMTPS/inet/smtpd_tls_wrappermode=yes" "$SMTPS/inet/smtpd_tls_security_level=encrypt" \
              "$SMTPS/inet/smtpd_tls_cert_file=$IN_CERT" "$SMTPS/inet/smtpd_tls_key_file=$IN_KEY" \
              "$SMTPS/inet/smtpd_tls_protocols=>=$IN_MIN" "$SMTPS/inet/smtpd_tls_mandatory_protocols=>=$IN_MIN" \
              "$SMTPS/inet/smtpd_tls_loglevel=1"
fi

# per-service override on every inbound smtpd listener (postconf -P does not accept spaces, so the list is comma separated)
PQ_HYBRIDS="X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"
case "$PQ" in prefer) PQ_CURVES="$PQ_HYBRIDS,X25519,X448,prime256v1,secp384r1,secp521r1";; require) PQ_CURVES="$PQ_HYBRIDS";; esac
while read -r svc type _ _ _ _ _ cmd _; do          # postconf -M: service type private unpriv chroot wakeup maxproc command
  [ "$type" = inet ] && [ "$cmd" = smtpd ] || continue
  # the implicit-TLS listener always has TLS; port 25 only when ALIASBOX_SMTP_TLS is not none
  if [ "$PQ" != off ] && { [ "$svc" = "$SMTPS" ] || [ "$IN_MODE" != none ]; }; then "${PC[@]}" -P "$svc/inet/tls_eecdh_auto_curves=$PQ_CURVES"
  else "${PC[@]}" -P -X "$svc/inet/tls_eecdh_auto_curves" 2>/dev/null || true; fi
done < <("${PC[@]}" -M)

# --- the masking domains and the alias lookup (AliasBox socketmap) ---
apply "virtual_alias_domains=$DOMAINS_SP" \
      "virtual_alias_maps=socketmap:inet:$MAP:alias" \
      "smtpd_reject_unlisted_recipient=yes" \
      "transport_maps=$TRANSPORTS"

# --- who may send (AliasBox policy service) and nothing may be relayed elsewhere ---
apply "smtpd_client_restrictions=check_policy_service inet:$POL" \
      "smtpd_relay_restrictions=reject_unauth_destination" \
      "smtpd_end_of_data_restrictions=check_policy_service inet:$POL" \
      "smtpd_recipient_restrictions=reject_non_fqdn_recipient, check_policy_service inet:$POL, reject_unauth_destination" \
      "smtpd_policy_service_default_action=451 4.3.5 policy service unavailable"

# --- SMTP login for sending systems without a fixed address (B-019): Postfix asks the AliasBox auth service (Dovecot, auth only) ---
#   ALIASBOX_SMTP_AUTH = false (default) | true    off: nothing is offered and nothing extra runs
#   ALIASBOX_SMTP_AUTH_SOCKET   Dovecot's auth socket as Postfix sees it (default private/aliasbox-auth, relative to the queue directory)
#   ALIASBOX_SMTP_AUTH_RATE     optional: login attempts per minute and client address, beyond that Postfix answers 450 (default 0 = no limit: a sending system
#                               that logs in on every connection at high volume needs thousands per minute; Dovecot already delays repeated failures
#                               and ALIASBOX_SMTP_CLIENT_CONNS bounds parallel connections. Postfix never applies it to $mynetworks, i.e. loopback)
#   ALIASBOX_SMTP_AUTH_ALLOW_PLAIN = true   lab only: also offer AUTH without TLS (default: AUTH is offered only after STARTTLS / on SMTPS)
# A login only identifies a *Source* (see the Sources page); who may send what is still decided by the policy service, and
# nothing can be relayed to foreign domains (permit_sasl_authenticated is deliberately NOT used).
case "${ALIASBOX_SMTP_AUTH:-false}" in true|1) AUTH=yes;; false|0|"") AUTH=no;; *) fail "ALIASBOX_SMTP_AUTH must be true or false";; esac
if [ "$AUTH" = yes ]; then
  AUTH_PLAIN="${ALIASBOX_SMTP_AUTH_ALLOW_PLAIN:-false}"
  case "$AUTH_PLAIN" in true|false) ;; *) fail "ALIASBOX_SMTP_AUTH_ALLOW_PLAIN must be true or false";; esac
  [ "$TLS_ANY" = yes ] || [ "$AUTH_PLAIN" = true ] || fail "ALIASBOX_SMTP_AUTH needs inbound TLS (ALIASBOX_SMTP_TLS_CERT/KEY or ALIASBOX_SMTPS_PORT): passwords must not cross the network in clear text"
  AUTH_RATE="${ALIASBOX_SMTP_AUTH_RATE:-0}"
  [[ "$AUTH_RATE" =~ ^[0-9]+$ ]] || fail "ALIASBOX_SMTP_AUTH_RATE must be a number"
  TLS_ONLY=yes; [ "$AUTH_PLAIN" = true ] && TLS_ONLY=no
  apply "smtpd_sasl_auth_enable=yes" "smtpd_sasl_type=dovecot" "smtpd_sasl_path=${ALIASBOX_SMTP_AUTH_SOCKET:-private/aliasbox-auth}" \
        "smtpd_sasl_security_options=noanonymous" "smtpd_tls_auth_only=$TLS_ONLY" "smtpd_client_auth_rate_limit=$AUTH_RATE"
else
  apply "smtpd_sasl_auth_enable=no" "smtpd_tls_auth_only=no" "smtpd_client_auth_rate_limit=0"
  "${PC[@]}" -X smtpd_sasl_type smtpd_sasl_path smtpd_sasl_security_options 2>/dev/null || true
fi

# --- delivery: everything leaves through the relay; only the ENVELOPE sender is rewritten ---
# Postfix's own senders (null sender, MAILER-DAEMON/double-bounce at this host) are never rewritten (C-066);
# the host name is matched exactly so a sending system cannot opt out of the rewrite with a look-alike sender, and
# smtpd refuses those two senders from the network. "$$" is a literal "$" in main.cf.
HOST_RE=$(printf '%s' "$ALIASBOX_HOSTNAME" | sed 's/[.]/\\./g')
apply "relayhost=$RELAYHOST" \
      "sender_canonical_classes=envelope_sender" \
      "sender_canonical_maps=regexp:{ { !/^(\"\"|(MAILER-DAEMON|double-bounce)@$HOST_RE)\$\$/ $ALIASBOX_ENVELOPE_FROM } }" \
      "smtpd_sender_restrictions=reject_non_fqdn_sender, check_sender_access regexp:{ { /^(MAILER-DAEMON|double-bounce)@$HOST_RE\$\$/ REJECT 5.7.1 reserved sender } }" \
      "allow_percent_hack=no" "swap_bangpath=no" \
      "smtp_tls_security_level=$RELAY_TLS" \
      "smtp_tls_CAfile=${ALIASBOX_RELAY_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}" \
      "smtp_tls_wrappermode=$WRAPPER" \
      "smtp_tls_loglevel=1" \
      "smtp_destination_concurrency_limit=$CONC" \
      "smtp_initial_destination_concurrency=$CONC" \
      "smtp_destination_concurrency_failed_cohort_limit=10" \
      "minimal_backoff_time=$RETRY_MIN" "maximal_backoff_time=$RETRY_MAX" "queue_run_delay=$RETRY_MIN" \
      "smtp_destination_rate_delay=${ALIASBOX_RELAY_RATE_DELAY:-0s}" \
      "smtp_connection_cache_on_demand=yes"
if [ -n "${ALIASBOX_RELAY_USER:-}" ]; then
  umask 077
  printf '%s %s:%s\n' "$RELAYHOST" "$ALIASBOX_RELAY_USER" "${ALIASBOX_RELAY_PASS:-}" > "$CD/sasl_passwd"
  postmap -c "$CD" "hash:$CD/sasl_passwd"
  apply "smtp_sasl_auth_enable=yes" "smtp_sasl_password_maps=hash:$CD/sasl_passwd" "smtp_sasl_security_options=noanonymous"
else
  apply "smtp_sasl_auth_enable=no"
fi

# --- logging: one searchable file, rotated daily by "postfix logrotate" (see deploy/aliasbox-logs.service).
# The compressor is a no-op on purpose: AliasBox gzips rotated files after ALIASBOX_COMPRESS_AFTER_DAYS (default 3)
# so recent days stay plain text, which ripgrep searches ~10x faster. ---
apply "maillog_file=$MAILLOG" \
      "maillog_file_permissions=0640" \
      "maillog_file_compressor=true" \
      "maillog_file_prefixes=/var,/dev/stdout,${MAILLOG%/*}"
echo "postfix configured in $CD (relay $RELAYHOST, domains: $DOMAINS_SP)"
