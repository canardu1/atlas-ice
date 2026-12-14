#!/usr/bin/env bash
# atlas-ice: small helper for day-to-day use.
set -uo pipefail
PREFIX=/opt/atlas-ice
UNITS=(atlas-ice-tarpit atlas-ice-shell atlas-ice-brain atlas-ice-lures)
need_root() { [ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }; }

case "${1:-help}" in
  status)
    echo "ATLAS//ICE $(cat $PREFIX/current/VERSION 2>/dev/null || echo '?')"
    for u in "${UNITS[@]}" crowdsec crowdsec-firewall-bouncer; do
      printf '  %-28s %s\n' "$u" "$(systemctl is-active "$u")"
    done
    printf '  %-28s %s\n' "auto-update" "$(systemctl is-enabled atlas-ice-update.timer 2>/dev/null)"
    command -v cscli >/dev/null && echo "  active bans: $(cscli decisions list -o raw 2>/dev/null | tail -n +2 | grep -c . || true)"
    ;;
  logs)
    svc="${2:-brain}"; journalctl -u "atlas-ice-$svc" -f -n 50 ;;
  unban)
    need_root; [ -n "${2:-}" ] || { echo "Usage: atlas-ice unban IP"; exit 1; }
    cscli decisions delete --ip "$2" ;;
  bans)
    need_root; cscli decisions list ;;
  restart)
    need_root; for u in "${UNITS[@]}"; do systemctl is-enabled --quiet "$u" && systemctl restart "$u"; done ;;
  update)
    need_root; "$PREFIX/current/scripts/update.sh" --force ;;
  reconfigure)
    need_root; bash "$PREFIX/current/install.sh" ;;
  password)
    need_root; grep -E '^DASH_PASS=' /etc/atlas-ice/secrets.env | cut -d= -f2- ;;
  uninstall)
    need_root; shift; bash "$PREFIX/current/uninstall.sh" "$@" ;;
  version)
    cat "$PREFIX/current/VERSION" ;;
  *)
    cat <<'HELP'
Usage: atlas-ice <command>
  status        services, auto-update and active bans
  logs [svc]    follow logs: brain (default), tarpit, shell, lures
  bans          list active bans               (sudo)
  unban IP      remove a ban                   (sudo)
  restart       restart the traps and the brain (sudo)
  update        update now from GitHub         (sudo)
  reconfigure   run the setup questions again  (sudo)
  password      show the dashboard password    (sudo)
  uninstall     remove ATLAS//ICE (--purge also deletes logs and data) (sudo)
HELP
    ;;
esac
