#!/usr/bin/env bash
# Removes ATLAS//ICE. CrowdSec and its firewall bouncer are left installed.
#   --purge   also delete logs and collected data
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)."; exit 1; }
PURGE=0; [ "${1:-}" = "--purge" ] && PURGE=1
DOMAIN="$(grep -E '^DASH_DOMAIN=' /etc/atlas-ice/atlas-ice.env 2>/dev/null | cut -d= -f2-)"
BAITD="$(grep -E '^BAIT_DOMAINS=' /etc/atlas-ice/atlas-ice.env 2>/dev/null | cut -d= -f2-)"

for u in atlas-ice-settings.path atlas-ice-kick.path atlas-ice-breaker.path atlas-ice-update.timer atlas-ice-sync.timer atlas-ice-perimeter.timer atlas-ice-brain atlas-ice-shell atlas-ice-tarpit atlas-ice-lures atlas-ice-redirect atlas-ice-galah atlas-ice-gopot; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
done
# stop removes the tagged NAT rules via ExecStop; drop any applied by hand too
[ -x /opt/atlas-ice/current/scripts/atlas-ice-redirect.sh ] && bash /opt/atlas-ice/current/scripts/atlas-ice-redirect.sh remove >/dev/null 2>&1 || true
rm -f /etc/systemd/system/atlas-ice-*.service /etc/systemd/system/atlas-ice-*.timer /etc/systemd/system/atlas-ice-*.path
systemctl daemon-reload

if [ -n "$DOMAIN" ] && [ -f "/var/www/vhosts/system/$DOMAIN/conf/vhost_nginx.conf" ]; then
  sed -i '/# BEGIN ATLAS-ICE/,/# END ATLAS-ICE/d' "/var/www/vhosts/system/$DOMAIN/conf/vhost_nginx.conf"
  /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$DOMAIN" >/dev/null 2>&1 || true
fi

for d in ${BAITD//,/ }; do
  NG="/var/www/vhosts/system/$d/conf/vhost_nginx.conf"
  [ -f "$NG" ] && sed -i '/# BEGIN ATLAS-ICE-BAIT/,/# END ATLAS-ICE-BAIT/d' "$NG"
  /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$d" >/dev/null 2>&1 || true
done

[ -x /opt/atlas-ice/current/scripts/plesk-firewall.sh ] && bash /opt/atlas-ice/current/scripts/plesk-firewall.sh close

if command -v cscli >/dev/null; then
  cscli machines delete atlas-ice-brain >/dev/null 2>&1 || true
  cscli bouncers delete atlas-ice-dashboard >/dev/null 2>&1 || true
  cscli allowlists delete atlas-ice >/dev/null 2>&1 || true
  cscli allowlists delete atlas-ice-breaker >/dev/null 2>&1 || true
  rm -f /etc/crowdsec/acquis.d/atlas-ice.yaml
  systemctl reload-or-restart crowdsec >/dev/null 2>&1 || true
fi

rm -rf /opt/atlas-ice /etc/atlas-ice /usr/local/bin/atlas-ice /usr/local/bin/atlas-ice-galah /usr/local/bin/atlas-ice-gopot /etc/logrotate.d/atlas-ice /etc/tmpfiles.d/atlas-ice.conf
if [ "$PURGE" -eq 1 ]; then
  rm -rf /var/log/atlas-ice /var/lib/atlas-ice /var/lib/atlas-ice-perimeter
  userdel atlas-ice >/dev/null 2>&1 || true
fi
echo "ATLAS//ICE removed. CrowdSec is still installed: 'apt purge crowdsec crowdsec-firewall-bouncer-iptables' to remove it too."
