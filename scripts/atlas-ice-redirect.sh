#!/usr/bin/env bash
# ATLAS//ICE — put the mail and FTP decoys on the real ports.
#
# The decoys bind high unprivileged ports; these iptables NAT REDIRECT rules
# send inbound traffic for :25, :110, :143 and :21 to them. The script is
# idempotent: every rule is probed with -C before it is appended, and the
# comment marker keeps removal exact.
#
# Usage: atlas-ice-redirect.sh apply|remove|status
# Env overrides (also set by install.sh): IPTABLES, LURE_SMTP_PORT (2525),
# LURE_POP3_PORT (8110), LURE_IMAP_PORT (8143), LURE_FTP_PORT (8021),
# REDIRECT_ENABLE="25,110,143,21" (the real ports to redirect, comma or space
# separated; install.sh drops the ones a real service already owns).
set -u
IPT="${IPTABLES:-iptables}"
SMTP="${LURE_SMTP_PORT:-2525}"; POP3="${LURE_POP3_PORT:-8110}"
IMAP="${LURE_IMAP_PORT:-8143}"; FTP="${LURE_FTP_PORT:-8021}"
# set-but-empty means "no decoys kept": redirect nothing (env file writes it either way)
REDIRECT_ENABLE="${REDIRECT_ENABLE-25 110 143 21}"
MARK="atlas-ice-redirect"

dst() { case "$1" in 25) echo "$SMTP";; 110) echo "$POP3";; 143) echo "$IMAP";; 21) echo "$FTP";; esac; }

case "${1:-apply}" in
apply)
  for p in ${REDIRECT_ENABLE//,/ }; do
    d="$(dst "$p")" || continue
    [ -n "$d" ] || continue
    $IPT -t nat -C PREROUTING -p tcp --dport "$p" -m addrtype --dst-type LOCAL -m comment --comment "$MARK" -j REDIRECT --to-ports "$d" 2>/dev/null \
      || $IPT -t nat -A PREROUTING -p tcp --dport "$p" -m addrtype --dst-type LOCAL -m comment --comment "$MARK" -j REDIRECT --to-ports "$d"
  done
  ;;
remove)
  # remove every tagged rule, not only the enabled ports: REDIRECT_ENABLE may
  # have shrunk since apply, and the stale rule must still come out
  for p in 25 110 143 21; do
    d="$(dst "$p")" || continue
    [ -n "$d" ] || continue
    while $IPT -t nat -C PREROUTING -p tcp --dport "$p" -m addrtype --dst-type LOCAL -m comment --comment "$MARK" -j REDIRECT --to-ports "$d" 2>/dev/null; do
      $IPT -t nat -D PREROUTING -p tcp --dport "$p" -m addrtype --dst-type LOCAL -m comment --comment "$MARK" -j REDIRECT --to-ports "$d"
    done
  done
  ;;
status)
  $IPT -t nat -L PREROUTING -n --line-numbers 2>/dev/null | grep "$MARK" || echo "no redirect rules"
  ;;
*)
  echo "usage: $0 apply|remove|status" >&2; exit 2 ;;
esac
