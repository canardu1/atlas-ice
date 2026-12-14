#!/usr/bin/env bash
# Self-update from GitHub releases, with automatic rollback.
# Run daily by atlas-ice-update.timer; "atlas-ice update" runs it by hand (--force).
set -uo pipefail
. /etc/atlas-ice/atlas-ice.env
FORCE=0; [ "${1:-}" = "--force" ] && FORCE=1
[ "${AUTO_UPDATE:-true}" = "true" ] || [ "$FORCE" -eq 1 ] || { echo "Auto-update is off."; exit 0; }

REPO="${ATLAS_REPO:-canardu1/atlas-ice}"
PREFIX=/opt/atlas-ice
CUR="$(cat "$PREFIX/current/VERSION" 2>/dev/null || echo none)"
LATEST="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
  | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')"
[ -n "$LATEST" ] || { echo "Cannot reach GitHub releases."; exit 1; }
if [ "$LATEST" = "$CUR" ]; then echo "Already on $CUR."; exit 0; fi
if [ "$(printf '%s\n%s\n' "${CUR#v}" "${LATEST#v}" | sort -V | tail -1)" != "${LATEST#v}" ]; then
  echo "Installed $CUR is newer than $LATEST: nothing to do."; exit 0
fi

echo "Updating $CUR -> $LATEST"
OLD="$(readlink -f "$PREFIX/current")"
# The release's own installer downloads, verifies and switches versions.
if curl -fsSL "https://raw.githubusercontent.com/$REPO/$LATEST/install.sh" -o /tmp/atlas-ice-install.sh \
   && bash /tmp/atlas-ice-install.sh --upgrade --version "$LATEST"; then
  rm -f /tmp/atlas-ice-install.sh
  echo "Updated to $LATEST."
  exit 0
fi
rm -f /tmp/atlas-ice-install.sh

echo "Update failed: rolling back to $CUR" >&2
if [ -d "$OLD" ]; then
  ln -sfn "$OLD" "$PREFIX/current"
  for u in "$OLD"/systemd/*; do install -m 644 "$u" /etc/systemd/system/; done
  systemctl daemon-reload
  systemctl restart atlas-ice-tarpit atlas-ice-shell atlas-ice-brain
  systemctl is-enabled --quiet atlas-ice-lures && systemctl restart atlas-ice-lures
fi
exit 1
