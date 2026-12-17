#!/usr/bin/env bash
# Opens or closes the trap ports in the Plesk firewall, through one rule named
# "ATLAS ICE traps" that only allows those ports. Does nothing without Plesk or when
# its firewall is off.
#
#   plesk-firewall.sh open 2222/tcp,2223/tcp,...   create or update the rule
#   plesk-firewall.sh close                        remove the rule
#
# Applying Plesk firewall rules rewrites iptables and drops the CrowdSec bouncer's
# rule and the mail/FTP NAT redirects, so both are restarted right after (sync.sh would also restore them
# within 5 minutes).
set -uo pipefail
NAME="ATLAS ICE traps"

command -v plesk >/dev/null 2>&1 || exit 0
plesk ext firewall --is-enabled 2>/dev/null | grep -qx enabled || exit 0

# "<id> <ports>" of our rule, or nothing
current() {
  plesk ext firewall --list-json 2>/dev/null | python3 -c '
import json, sys
try:
    rules = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for r in rules:
    if r.get("name") == sys.argv[1]:
        print(r.get("id"), r.get("ports", ""))
        break
' "$NAME"
}

apply() {
  # --apply waits for a --confirm from a second session and rolls back without it;
  # the rule only allows ports, so confirming automatically cannot lock anyone out.
  plesk ext firewall --apply -auto-confirm-this-may-lock-me-out-of-the-server >/dev/null || {
    echo "Could not apply the Plesk firewall rules: open the trap ports in Tools & Settings > Firewall." >&2
    return 1
  }
  if systemctl is-active --quiet crowdsec-firewall-bouncer; then
    systemctl restart crowdsec-firewall-bouncer
  fi
  # the rewrite also drops the NAT rules that put the mail/FTP decoys on the real ports
  if systemctl is-active --quiet atlas-ice-redirect; then
    systemctl restart atlas-ice-redirect
  fi
}

norm() { tr ',' '\n' <<< "$1" | sed '/^$/d' | sort -u | paste -sd, -; }

case "${1:-}" in
  open)
    want="$(norm "${2:-}")"
    [ -n "$want" ] || { echo "Usage: $0 open PORT/tcp,..." >&2; exit 2; }
    read -r id have < <(current) || true
    if [ -n "${id:-}" ] && [ "$(norm "${have:-}")" = "$want" ]; then
      exit 0
    fi
    args=(-name "$NAME" -direction input -action allow -ports "$want")
    [ -n "${id:-}" ] && args=(-id "$id" "${args[@]}")
    plesk ext firewall --set-rule "${args[@]}" >/dev/null || exit 1
    apply && echo "Plesk firewall: trap ports open ($want)."
    ;;
  close)
    read -r id _ < <(current) || true
    [ -n "${id:-}" ] || exit 0
    plesk ext firewall --remove-rules -ids "$id" >/dev/null || exit 1
    apply && echo "Plesk firewall: trap ports closed."
    ;;
  *)
    echo "Usage: $0 open PORT/tcp,... | close" >&2
    exit 2
    ;;
esac
