#!/usr/bin/env bash
# ATLAS//ICE — regenerate the deterministic-pipe test fixtures.
#
# The fake shell's pipe engine is checked against REAL GNU tools: for every
# (fixture, pipeline) pair in scripts/shell-fixture-specs.txt we run the
# pipeline inside an ubuntu:22.04 container on the recorded fixture and store
# the exact output (+ non-zero exit code) in testdata/exp/. The Go tests then
# require the engine to reproduce those bytes.
#
# Usage: scripts/gen-shell-fixtures.sh <beelzebub-checkout>
#   (testdata dir: <checkout>/internal/protocols/strategies/SSH/testdata)
set -euo pipefail

CHECKOUT="${1:?usage: gen-shell-fixtures.sh <beelzebub checkout>}"
TD="$CHECKOUT/internal/protocols/strategies/SSH/testdata"
[ -d "$TD" ] || { echo "no testdata dir at $TD" >&2; exit 1; }
mkdir -p "$TD/exp"
rm -f "$TD/exp/"*.txt "$TD/exp/"*.exit

SPECS="$(dirname "$0")/shell-fixture-specs.txt"
while IFS='|' read -r name fix pipe; do
  case "$name" in ''|\#*) continue;; esac
  # feed the fixture through stdin: no volume mount needed
  cat "$TD/$fix" | docker run --rm -i ubuntu:22.04 bash -c \
    "cat > /tmp/in.txt; cat /tmp/in.txt | $pipe; echo \"EXIT:\$?\" >&2" \
    > "$TD/exp/$name.txt" 2> "$TD/exp/$name.exit"
done < "$SPECS"

# keep only non-zero exit codes: zero is the default assumption
for f in "$TD/exp/"*.exit; do
  if grep -q 'EXIT:0' "$f"; then
    rm -f "$f"
  else
    grep -o 'EXIT:[0-9]*' "$f" | cut -d: -f2 > "$f.tmp" && mv "$f.tmp" "$f"
  fi
done
echo "regenerated $(ls "$TD/exp/"*.txt | wc -l | tr -d ' ') expected outputs in $TD/exp"
