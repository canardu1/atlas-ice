#!/usr/bin/env bash
# Kills every TCP socket toward one attacker, at once. The brain runs unprivileged
# and cannot do it, so when an IP is banned it drops {"ip": "..."} into
# kick-request.json and the atlas-ice-kick.path unit runs this helper as root —
# the same contract the settings helper (scripts/settings.py) already uses.
# `ss -K` frees the sockets of the tarpit, the fake shells and the TCP decoys;
# the CrowdSec bouncer already drops the packets either way.
set -u

REQ=/var/lib/atlas-ice/kick-request.json
[ -f "$REQ" ] || exit 0

ip="$(sed -nE 's/.*"ip"[[:space:]]*:[[:space:]]*"([0-9a-fA-F.:]{1,45})".*/\1/p' "$REQ" | head -n1)"
rm -f "$REQ"

# Only ever a bare IP, no options, nothing else: it goes on a command line.
[[ "$ip" =~ ^[0-9a-fA-F.:]{2,45}$ ]] || exit 1
[[ "$ip" =~ [.:] ]] || exit 1

ss -K dst "$ip" 2>/dev/null || true
exit 0
