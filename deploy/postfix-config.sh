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

# --- inbound TLS: platforms -> AliasBox on port 25 (STARTTLS) ---
#   ALIASBOX_SMTP_TLS_CERT / ALIASBOX_SMTP_TLS_KEY   PEM files (certificate chain, private key; readable by root)
#   ALIASBOX_SMTP_TLS = none | may | encrypt         default: may when a certificate is configured, otherwise none
#       may      offer STARTTLS; platforms that cannot use TLS can still connect in clear
#       encrypt  require STARTTLS: a platform that does not use TLS is refused (530)
#   ALIASBOX_SMTP_TLS_MIN = TLSv1.2 (default) | TLSv1.3 | TLSv1.1 | TLSv1   oldest protocol accepted
IN_CERT="${ALIASBOX_SMTP_TLS_CERT:-}"; IN_KEY="${ALIASBOX_SMTP_TLS_KEY:-}"; IN_MIN="${ALIASBOX_SMTP_TLS_MIN:-TLSv1.2}"
IN_MODE="${ALIASBOX_SMTP_TLS:-}"
if [ -z "$IN_MODE" ]; then [ -n "$IN_CERT" ] && IN_MODE=may || IN_MODE=none; fi
case "$IN_MODE" in none|may|encrypt) ;; *) fail "ALIASBOX_SMTP_TLS must be none, may or encrypt";; esac
case "$IN_MIN" in TLSv1|TLSv1.1|TLSv1.2|TLSv1.3) ;; *) fail "ALIASBOX_SMTP_TLS_MIN must be TLSv1, TLSv1.1, TLSv1.2 or TLSv1.3";; esac
if [ "$IN_MODE" != none ]; then
  [ -n "$IN_CERT" ] && [ -n "$IN_KEY" ] || fail "ALIASBOX_SMTP_TLS=$IN_MODE needs ALIASBOX_SMTP_TLS_CERT and ALIASBOX_SMTP_TLS_KEY"
  [ -r "$IN_CERT" ] || fail "cannot read ALIASBOX_SMTP_TLS_CERT ($IN_CERT)"
  [ -r "$IN_KEY" ] || fail "cannot read ALIASBOX_SMTP_TLS_KEY ($IN_KEY)"
fi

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
      "maximal_queue_lifetime=${ALIASBOX_QUEUE_LIFETIME:-1d}" \
      "bounce_queue_lifetime=${ALIASBOX_QUEUE_LIFETIME:-1d}"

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

# --- the masking domains and the alias lookup (AliasBox socketmap) ---
apply "virtual_alias_domains=$DOMAINS_SP" \
      "virtual_alias_maps=socketmap:inet:$MAP:alias" \
      "smtpd_reject_unlisted_recipient=yes" \
      "transport_maps=inline:{ { discard.aliasbox.invalid = discard: } }"

# --- who may send (AliasBox policy service) and nothing may be relayed elsewhere ---
apply "smtpd_client_restrictions=check_policy_service inet:$POL" \
      "smtpd_relay_restrictions=reject_unauth_destination" \
      "smtpd_end_of_data_restrictions=check_policy_service inet:$POL" \
      "smtpd_recipient_restrictions=reject_non_fqdn_recipient, check_policy_service inet:$POL, reject_unauth_destination" \
      "smtpd_policy_service_default_action=451 4.3.5 policy service unavailable"

# --- delivery: everything leaves through the relay; only the ENVELOPE sender is rewritten ---
apply "relayhost=$RELAYHOST" \
      "sender_canonical_classes=envelope_sender" \
      "sender_canonical_maps=regexp:{ { /./ $ALIASBOX_ENVELOPE_FROM } }" \
      "smtp_tls_security_level=$RELAY_TLS" \
      "smtp_tls_CAfile=${ALIASBOX_RELAY_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}" \
      "smtp_tls_wrappermode=$WRAPPER" \
      "smtp_tls_loglevel=1" \
      "smtp_destination_concurrency_limit=${ALIASBOX_RELAY_CONCURRENCY:-20}" \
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
