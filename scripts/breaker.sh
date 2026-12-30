#!/usr/bin/env bash
# Keeps CrowdSec from banning the owner's own test. CrowdSec reads some logs by itself, so
# the brain cannot hold that ban back: it drops {"op","ip","id"} into breaker-request.json
# and the atlas-ice-breaker.path unit runs this helper as root, the same way kick.sh works.
# The address goes on a list of its own, which sync.sh does not touch, and leaves it by
# itself after 70 minutes even if nobody asks.
set -u

REQ="${BREAKER_REQ:-/var/lib/atlas-ice/breaker-request.json}"
RUN="${BREAKER_RUN:-/run/atlas-ice-breaker}"
LIST=atlas-ice-breaker
[ -f "$REQ" ] || exit 0

field() { sed -nE 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"([^"]{1,64})".*/\1/p' "$REQ" | head -n1; }
op="$(field op)"; ip="$(field ip)"; id="$(field id)"
rm -f "$REQ"

# Only ever one bare address, no ranges and no options: it goes on a command line.
[[ "$id" =~ ^[A-Z0-9]{1,16}$ ]] || exit 1
[[ "$ip" =~ ^[0-9a-fA-F][0-9a-fA-F.:]{1,44}$ && "$ip" =~ [.:] ]] || exit 1

ok=ok
case "$op" in
  guard)
    cscli allowlists create "$LIST" -d "ATLAS//ICE: the owner's own test, for an hour" >/dev/null 2>&1 || true
    cscli allowlists remove "$LIST" "$ip" >/dev/null 2>&1 || true   # start the time over
    cscli allowlists add "$LIST" "$ip" -e 70m >/dev/null 2>&1 || ok=failed ;;
  release)
    cscli allowlists remove "$LIST" "$ip" >/dev/null 2>&1 || ok=failed ;;
  *) exit 1 ;;
esac

install -d -m 0755 "$RUN" && echo "$id $ok" > "$RUN/.ack" && chmod 0644 "$RUN/.ack" && mv "$RUN/.ack" "$RUN/ack"
