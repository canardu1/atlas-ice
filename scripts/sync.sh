#!/usr/bin/env bash
# Keeps the CrowdSec allowlist in step with ALLOWLIST (dynamic-DNS hostnames are
# re-resolved every run) and makes sure the firewall bouncer's rules survive a
# Plesk firewall reload. Run by atlas-ice-sync.timer every 5 minutes.
set -uo pipefail
. /etc/atlas-ice/atlas-ice.env
LAST=/var/lib/atlas-ice/allowlist.synced
LIST=atlas-ice

want=()
IFS=',' read -ra entries <<< "${ALLOWLIST:-}"
for e in "${entries[@]}"; do
  e="$(echo "$e" | tr -d '[:space:]')"; [ -z "$e" ] && continue
  if [[ "$e" =~ ^[0-9a-fA-F:.]+(/[0-9]+)?$ ]]; then
    want+=("$e")
  else
    while read -r ip; do [ -n "$ip" ] && want+=("$ip"); done < <(getent ahosts "$e" | awk '{print $1}' | sort -u)
  fi
done

if cscli allowlists --help >/dev/null 2>&1; then
  cscli allowlists create "$LIST" -d "ATLAS//ICE: never ban these" >/dev/null 2>&1 || true
  for ip in "${want[@]}"; do
    cscli allowlists add "$LIST" "$ip" >/dev/null 2>&1 || true
    if [[ "$ip" == */* ]]; then cscli decisions delete --range "$ip" >/dev/null 2>&1 || true
    else cscli decisions delete --ip "$ip" >/dev/null 2>&1 || true; fi
  done
  if [ -f "$LAST" ]; then
    while read -r old; do
      [ -z "$old" ] && continue
      printf '%s\n' "${want[@]}" | grep -qxF "$old" || cscli allowlists remove "$LIST" "$old" >/dev/null 2>&1 || true
    done < "$LAST"
  fi
  printf '%s\n' "${want[@]}" > "$LAST"
else
  echo "This CrowdSec version has no allowlists: update CrowdSec (apt upgrade crowdsec)." >&2
fi

# Plesk rewrites iptables when its firewall rules are applied: put the bouncer back.
if systemctl is-active --quiet crowdsec-firewall-bouncer; then
  if ! iptables -S INPUT 2>/dev/null | grep -qi crowdsec; then
    echo "CrowdSec rules missing from INPUT: restarting the firewall bouncer"
    systemctl restart crowdsec-firewall-bouncer
  fi
fi
# ...and the NAT rules that put the mail/FTP decoys on the real ports
if systemctl is-active --quiet atlas-ice-redirect; then
  if ! iptables -t nat -S PREROUTING 2>/dev/null | grep -q atlas-ice-redirect; then
    echo "Mail/FTP redirect rules missing: restarting atlas-ice-redirect"
    systemctl restart atlas-ice-redirect
  fi
fi
exit 0
