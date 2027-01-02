#!/usr/bin/env bash
# ATLAS//ICE installer for Ubuntu servers (Plesk-aware).
#
#   curl -fsSL https://raw.githubusercontent.com/canardu1/atlas-ice/main/install.sh | sudo bash
#
# Options:
#   --yes        non-interactive: use defaults, environment variables and the existing config
#   --upgrade    used by the updater: keep the config, never ask anything
#   --version V  install release tag V instead of the latest
#
# Settings can also be passed as environment variables (sudo -E or VAR=x before bash):
#   TARPIT_PORT SHELL_PORT SHELL_ADMIT_AFTER ALLOWLIST DASH_DOMAIN NODE_NAME AUTO_UPDATE QUICKSAND TARPIT_BAN
#   LURES (comma list of maze,wp,bait,es,eth,redis,telnet,mcp,ollama,vector,agentbait,docker,weblogic,pulsar,btc,smtp,pop3,imap,ftp,adb or none) BAIT_DOMAINS LURE_BAN
#   HUMAN_BAN (true|false: ban humans on sight instead of letting them play) SESSION_IDLE_MIN (idle shell timeout)
#   ABUSEIPDB_KEY (optional) ABUSEIPDB_AUTO (true|false)
#   AI_PROVIDER (deepseek|openai|claude|ollama|none) AI_MODEL OPEN_AI_SECRET_KEY (API key)
#   AI_BASE_URL (another OpenAI-compatible service, with AI_PROVIDER=openai; "none" goes back to OpenAI) OLLAMA_INSTALL (yes|no)
set -Eeuo pipefail

REPO="${ATLAS_REPO:-canardu1/atlas-ice}"
PREFIX=/opt/atlas-ice
ETC=/etc/atlas-ice
LOGDIR=/var/log/atlas-ice
STATE=/var/lib/atlas-ice
SVC_USER=atlas-ice
UNITS=(atlas-ice-tarpit atlas-ice-shell atlas-ice-brain)
ALL_LURES="maze,wp,bait,es,eth,redis,telnet,mcp,ollama,vector,agentbait,docker,weblogic,pulsar,btc,smtp,pop3,imap,ftp,adb"

YES=0; UPGRADE=0; WANT_VERSION=""
while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) YES=1 ;;
    --upgrade) UPGRADE=1; YES=1 ;;
    --version) WANT_VERSION="${2:-}"; shift ;;
    -h|--help) awk 'NR>1{if(/^#/)print;else exit}' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

c_cyan=$'\e[36m'; c_red=$'\e[31m'; c_yel=$'\e[33m'; c_off=$'\e[0m'
info() { printf '%s>>%s %s\n' "$c_cyan" "$c_off" "$*"; }
warn() { printf '%s!!%s %s\n' "$c_yel" "$c_off" "$*" >&2; }
die()  { printf '%sxx%s %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }
trap 'die "failed at line $LINENO: $BASH_COMMAND"' ERR

[ "$(id -u)" -eq 0 ] || die "Run as root (sudo)."
command -v systemctl >/dev/null || die "systemd is required."

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "Unsupported CPU architecture: $(uname -m)" ;;
esac

# ---------------------------------------------------------------- bootstrap
# Run from curl: download the release, verify it and re-run its own installer.
# pwd -P: run as /opt/atlas-ice/current/install.sh (atlas-ice reconfigure), this must be the
# release folder itself, or the copy below would delete the release it is running from
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd -P || echo /)"
if [ ! -x "$SELF_DIR/bin/atlas-ice-brain" ]; then
  for t in curl tar sha256sum; do command -v "$t" >/dev/null || die "Missing $t (apt-get install $t)."; done
  if [ -z "$WANT_VERSION" ]; then
    WANT_VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
      | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')" || true
    [ -n "$WANT_VERSION" ] || die "Could not find the latest release of $REPO."
  fi
  info "Downloading ATLAS//ICE $WANT_VERSION ($ARCH)"
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  BASE="https://github.com/$REPO/releases/download/$WANT_VERSION"
  PKG="atlas-ice-$WANT_VERSION-linux-$ARCH.tar.gz"
  curl -fsSL -o "$TMP/$PKG" "$BASE/$PKG"
  curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
  (cd "$TMP" && grep " $PKG\$" SHA256SUMS | sha256sum -c --quiet -) || die "Checksum mismatch for $PKG."
  DEST="$PREFIX/releases/$WANT_VERSION"
  rm -rf "$DEST"; mkdir -p "$DEST"
  tar -xzf "$TMP/$PKG" -C "$DEST" --strip-components=1
  rm -rf "$TMP"; trap - EXIT
  ARGS=(); [ "$YES" -eq 1 ] && ARGS+=(--yes); [ "$UPGRADE" -eq 1 ] && ARGS+=(--upgrade)
  exec bash "$DEST/install.sh" "${ARGS[@]}"
fi

SRC="$SELF_DIR"
ATLAS_VERSION="$(cat "$SRC/VERSION" 2>/dev/null || echo dev)"   # not VERSION: /etc/os-release sets that
info "Installing ATLAS//ICE $ATLAS_VERSION from $SRC"

# ---------------------------------------------------------------- preflight
. /etc/os-release 2>/dev/null || true
case "${ID:-}" in
  ubuntu|debian) ;;
  *) warn "Tested on Ubuntu only (found ${PRETTY_NAME:-unknown}). Continuing." ;;
esac
PLESK=0; [ -d /usr/local/psa ] && PLESK=1 && info "Plesk detected."
export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------- config
mkdir -p "$ETC/beelzebub/services"
chmod 750 "$ETC"
CONF="$ETC/atlas-ice.env"; SECRETS="$ETC/secrets.env"
getv() { [ -f "$2" ] && grep -E "^$1=" "$2" | tail -1 | cut -d= -f2- || true; }
rand() { head -c 32 /dev/urandom | sha256sum | cut -c1-"${1:-40}"; }

ssh_ip() {
  local ip="${SSH_CLIENT:-}"; ip="${ip%% *}"
  [ -z "$ip" ] && ip="$( { who -m </dev/tty; } 2>/dev/null | sed -nE 's/.*\(([0-9a-fA-F:.]+)\).*/\1/p' || true)"
  echo "$ip"
}

TTY=0; [ "$YES" -eq 0 ] && [ -r /dev/tty ] && TTY=1
ask() { # ask VAR "Question" default
  local var="$1" q="$2" def="$3" ans
  if [ "$TTY" -eq 1 ]; then
    read -r -p "$q [$def]: " ans </dev/tty || true
    printf -v "$var" '%s' "${ans:-$def}"
  else
    printf -v "$var" '%s' "$def"
  fi
}
clear_none() {
  local name="$1" v=""
  v="${!name}"
  [ "$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" = none ] && printf -v "$name" '%s' ""
  return 0
}

ask_secret() {
  local var="$1" q="$2" def="$3" ans shown="none"
  [ -n "$def" ] && shown="keep current"
  if [ "$TTY" -eq 1 ]; then
    read -r -s -p "$q [$shown]: " ans </dev/tty || true; echo >/dev/tty
    printf -v "$var" '%s' "${ans:-$def}"
  else
    printf -v "$var" '%s' "$def"
  fi
}

port_busy() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q . ; }

D_TARPIT="${TARPIT_PORT:-$(getv TARPIT_PORT "$CONF")}"; D_TARPIT="${D_TARPIT:-2222}"
D_SHELL="${SHELL_PORT:-$(getv SHELL_PORT "$CONF")}";   D_SHELL="${D_SHELL:-2223}"
D_ALLOW="${ALLOWLIST:-$(getv ALLOWLIST "$CONF")}";     D_ALLOW="${D_ALLOW:-$(ssh_ip)}"
D_DOMAIN="${DASH_DOMAIN:-$(getv DASH_DOMAIN "$CONF")}"
# the websites set up last time, to clean the ones that are no longer wanted
OLD_DOMAIN="$(getv DASH_DOMAIN "$CONF")"; OLD_BAITD="$(getv BAIT_DOMAINS "$CONF")"
D_NODE="${NODE_NAME:-$(getv NODE_NAME "$CONF")}";      D_NODE="${D_NODE:-$(hostname -s)}"
D_AUTO="${AUTO_UPDATE:-$(getv AUTO_UPDATE "$CONF")}";  D_AUTO="${D_AUTO:-true}"
GIVEN_KEY="${OPEN_AI_SECRET_KEY:-}"
D_KEY="${GIVEN_KEY:-$(getv OPEN_AI_SECRET_KEY "$SECRETS")}"
D_PROV="${AI_PROVIDER:-$(getv AI_PROVIDER "$CONF")}"; D_PROV="${D_PROV:-deepseek}"
D_MODEL="${AI_MODEL:-$(getv AI_MODEL "$CONF")}"
OLD_BASE="$(getv AI_BASE_URL "$CONF")"; D_BASE="${AI_BASE_URL:-$OLD_BASE}"

if [ "$UPGRADE" -eq 0 ] && [ "$TTY" -eq 1 ]; then
  cat >/dev/tty <<'EOF'

  ATLAS//ICE setup. Press Enter to accept the value in brackets.
  Keep the trap ports away from your real SSH port until you move it (see README).
  Only the tarpit and AI shell ports are asked: both are fake SSH, so they
  depend on your real SSH port. The decoy ports and the others can be changed
  too: set them in /etc/atlas-ice/atlas-ice.env, then run
  'sudo atlas-ice reconfigure' (the decoy ports are in the manual, Settings).

EOF
fi
while :; do
  ask TARPIT_PORT "Tarpit port (fake SSH banner)" "$D_TARPIT"
  ask SHELL_PORT  "AI shell port (fake SSH login)" "$D_SHELL"
  ok=1
  for p in "$TARPIT_PORT" "$SHELL_PORT"; do
    [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || { warn "Invalid port: $p"; ok=0; }
  done
  [ "$TARPIT_PORT" != "$SHELL_PORT" ] || { warn "The two ports must differ."; ok=0; }
  for p in "$TARPIT_PORT" "$SHELL_PORT"; do
    if port_busy "$p" && ! ss -Hltnp "sport = :$p" 2>/dev/null | grep -qE 'atlas-ice|endlessh|beelzebub'; then
      warn "Port $p is already in use by another program."; ok=0
    fi
  done
  [ "$ok" -eq 1 ] && break
  [ "$TTY" -eq 1 ] || die "Fix the ports (TARPIT_PORT / SHELL_PORT) and run again."
  D_TARPIT="$TARPIT_PORT"; D_SHELL="$SHELL_PORT"
done
D_QUICK="${QUICKSAND:-$(getv QUICKSAND "$CONF")}"; D_QUICK="${D_QUICK:-true}"
# fake shell: from this password attempt of the same IP any password gets in (0 = only the list)
SHELL_ADMIT_AFTER="${SHELL_ADMIT_AFTER:-$(getv SHELL_ADMIT_AFTER "$CONF")}"; SHELL_ADMIT_AFTER="${SHELL_ADMIT_AFTER:-3}"
[[ "$SHELL_ADMIT_AFTER" =~ ^[0-9]+$ ]] || SHELL_ADMIT_AFTER=3
ask QUICKSAND "Quicksand: slow the tarpit down for bots that come back (true/false)" "$D_QUICK"
D_TBAN="${TARPIT_BAN:-$(getv TARPIT_BAN "$CONF")}"; D_TBAN="${D_TBAN:-false}"
ask TARPIT_BAN "Also ban IPs that scan the tarpit? (false keeps more bots playing; true is stricter)" "$D_TBAN"
ask ALLOWLIST "Never ban these (IPs, CIDRs or dynamic-DNS hostnames, comma separated)" "$D_ALLOW"
# commas only: the env file is also sourced by bash, where an unquoted space breaks it
ALLOWLIST="$(printf '%s' "$ALLOWLIST" | tr -s '[:space:],' ',' | sed 's/^,//; s/,$//')"
# ----- AI behind the fake shell
default_model() { case "$1" in openai) echo gpt-4o-mini ;; claude) echo claude-haiku-5-5 ;; deepseek) echo deepseek-chat ;; ollama) echo qwen2.5:1.5b ;; *) echo "" ;; esac; }
while :; do
  ask AI_PROVIDER "AI for the fake shell: deepseek (cheap), openai, claude, ollama (local, free) or none" "$D_PROV"
  AI_PROVIDER="$(echo "$AI_PROVIDER" | tr '[:upper:]' '[:lower:]')"
  [ "$AI_PROVIDER" = anthropic ] && AI_PROVIDER=claude
  case "$AI_PROVIDER" in deepseek|openai|claude|ollama|none) break ;; esac
  warn "Choose deepseek, openai, claude, ollama or none."
  [ "$TTY" -eq 1 ] || die "AI_PROVIDER must be deepseek, openai, claude, ollama or none."
done
[ "$AI_PROVIDER" != "$D_PROV" ] && D_MODEL=""   # provider changed: suggest its own model
# another OpenAI-compatible service. ollama and none use no key: they keep the address, so the saved key stays tied to it
AI_BASE_URL="$OLD_BASE"
case "$AI_PROVIDER" in
  deepseek|claude) AI_BASE_URL="" ;;
  openai)
    while :; do
      ask AI_BASE_URL "Address of another OpenAI-compatible service, like https://llm.example.com/v1 (none = OpenAI itself)" "${D_BASE:-none}"
      clear_none AI_BASE_URL
      if url="$(python3 -I "$SRC/scripts/settings.py" ai-url "$AI_BASE_URL" 2>&1)"; then AI_BASE_URL="$url"; break; fi
      [ "$TTY" -eq 1 ] || die "$url"
      warn "$url"
    done ;;
esac
if [ "$AI_BASE_URL" != "$OLD_BASE" ]; then
  # a key saved for one address is never sent to another
  [ -n "${GIVEN_KEY:-}" ] || D_KEY=""
  [ -n "$AI_BASE_URL" ] || D_MODEL=""
fi
case "$AI_PROVIDER" in
  openai|deepseek|claude)
    case "$AI_PROVIDER" in deepseek) KEYNAME=DeepSeek ;; claude) KEYNAME=Claude ;; *) KEYNAME=OpenAI ;; esac
    [ -z "$AI_BASE_URL" ] || KEYNAME="The service's"
    # a key saved for another provider is never offered, nor sent, to this one
    case "$AI_PROVIDER:$D_KEY" in claude:|claude:sk-ant-*) ;; claude:*|*:sk-ant-*) D_KEY="" ;; esac
    ask_secret OPEN_AI_SECRET_KEY "$KEYNAME API key" "$D_KEY"
    [ -n "$OPEN_AI_SECRET_KEY" ] || warn "No API key: the fake shell will answer 'command not found' to everything." ;;
  *) OPEN_AI_SECRET_KEY="$D_KEY" ;;
esac
AI_MODEL=""
CUSTOM_AI=false; [ "$AI_PROVIDER" = openai ] && [ -n "$AI_BASE_URL" ] && CUSTOM_AI=true
if [ "$CUSTOM_AI" = true ]; then
  while [ -z "$AI_MODEL" ]; do
    ask AI_MODEL "Model, as the service names it" "$D_MODEL"
    [ -n "$AI_MODEL" ] || [ "$TTY" -eq 1 ] || die "AI_BASE_URL needs AI_MODEL: another service has no default model."
  done
elif [ "$AI_PROVIDER" != none ]; then
  ask AI_MODEL "Model" "${D_MODEL:-$(default_model "$AI_PROVIDER")}"
fi
case "$AI_PROVIDER" in
  deepseek) AI_HOST="https://api.deepseek.com/chat/completions" ;;
  ollama)   AI_HOST="http://127.0.0.1:11434/api/chat" ;;
  openai)   AI_HOST="${AI_BASE_URL:+$AI_BASE_URL/chat/completions}" ;;
  *)        AI_HOST="" ;;
esac
# One real question to another service: it says whether address, key and model work, and whether the
# model can skip its reasoning. If nobody answers, the last known value stays and the install goes on.
AI_REASONING=""
if [ "$CUSTOM_AI" = true ] && [ -n "$OPEN_AI_SECRET_KEY" ]; then
  info "Asking the AI service one question"
  if ans="$(AI_BASE_URL="$AI_BASE_URL" AI_MODEL="$AI_MODEL" OPEN_AI_SECRET_KEY="$OPEN_AI_SECRET_KEY" \
      python3 -I "$SRC/scripts/settings.py" ai-check 2>&1)"; then
    AI_REASONING="$ans"
  else
    AI_REASONING="$(getv AI_REASONING "$CONF")"
    warn "AI check failed: $ans"
  fi
fi
# The anti prompt-injection check costs a second call per command: on for cloud models, off for local ones.
AI_VALIDATE="$(getv AI_VALIDATE "$CONF")"
if [ -z "$AI_VALIDATE" ] || [ "$AI_PROVIDER" != "$D_PROV" ]; then
  if [ "$AI_PROVIDER" = ollama ]; then AI_VALIDATE=false; else AI_VALIDATE=true; fi
fi
OLLAMA_INSTALL="${OLLAMA_INSTALL:-}"
if [ "$AI_PROVIDER" = ollama ] && ! command -v ollama >/dev/null; then
  ask OLLAMA_INSTALL "Ollama is not installed. Install it here, limited to half a CPU and 4 GB of RAM? (yes/no)" "${OLLAMA_INSTALL:-yes}"
fi
# ----- decoys
# LURES_SKIPPED: decoys left out last time because their port was busy, tried again now
D_LURES="$(getv LURES "$CONF"),$(getv LURES_SKIPPED "$CONF")"; D_LURES="${D_LURES#,}"
D_LURES="${LURES:-${D_LURES%,}}"
# an empty LURES in the saved settings is a choice (none), not a missing answer
if [ -z "$D_LURES" ] && grep -q '^LURES=' "$CONF" 2>/dev/null; then D_LURES=none; fi
D_LURES="${D_LURES:-$ALL_LURES}"
ask LURES "Decoys to run: maze, wp, bait, es, eth, redis, telnet, mcp, ollama, vector, agentbait, docker, weblogic, pulsar, btc, smtp, pop3, imap, ftp, adb (comma separated, or none)" "$D_LURES"
LURES="$(echo "$LURES" | tr -d ' ' | tr '[:upper:]' '[:lower:]')"; [ "$LURES" = none ] && LURES=""
lure_port() { local v; v="$(getv "$1" "$CONF")"; printf -v "$1" '%s' "${!1:-${v:-$2}}"; }
lure_port LURE_HTTP_PORT 8088; lure_port LURE_ES_PORT 9200; lure_port LURE_ETH_PORT 8545
lure_port LURE_REDIS_PORT 6379; lure_port TELNET_PORT 23; lure_port MCP_PORT 8000
lure_port LURE_OLLAMA_PORT 11434; lure_port LURE_VECTOR_PORT 6333; lure_port LURE_DOCKER_PORT 2375
lure_port LURE_WEBLOGIC_PORT 7001; lure_port LURE_PULSAR_PORT 8080; lure_port LURE_BTC_PORT 8332
# mail and FTP decoys bind high ports; iptables REDIRECT puts them on the real ones
lure_port LURE_SMTP_PORT 2525; lure_port LURE_POP3_PORT 8110; lure_port LURE_IMAP_PORT 8143; lure_port LURE_FTP_PORT 8021
lure_port LURE_ADB_PORT 5555
# a decoy whose port is taken by a real service is left out of this run: the decoy
# service would stop at startup if LURES listed it
KEPT=""; LURES_SKIPPED=""
for l in ${LURES//,/ }; do
  case ",$KEPT,$LURES_SKIPPED," in *",$l,"*) continue ;; esac
  real="" # the public port a REDIRECT rule would claim for this decoy
  case "$l" in maze|wp|bait|agentbait) p=$LURE_HTTP_PORT ;; ollama) p=$LURE_OLLAMA_PORT ;; vector) p=$LURE_VECTOR_PORT ;; docker) p=$LURE_DOCKER_PORT ;; es) p=$LURE_ES_PORT ;; eth) p=$LURE_ETH_PORT ;;
    redis) p=$LURE_REDIS_PORT ;; telnet) p=$TELNET_PORT ;; mcp) p=$MCP_PORT ;; weblogic) p=$LURE_WEBLOGIC_PORT ;; pulsar) p=$LURE_PULSAR_PORT ;; btc) p=$LURE_BTC_PORT ;;
    smtp) p=$LURE_SMTP_PORT; real=25 ;; pop3) p=$LURE_POP3_PORT; real=110 ;; imap) p=$LURE_IMAP_PORT; real=143 ;; ftp) p=$LURE_FTP_PORT; real=21 ;;
    adb) p=$LURE_ADB_PORT ;;
    *) warn "Unknown decoy: $l"; continue ;; esac
  if port_busy "$p" && ! ss -Hltnp "sport = :$p" 2>/dev/null | grep -qE 'atlas-ice|beelzebub'; then
    warn "Port $p is used by another service: leaving out the '$l' decoy until the next update or reconfigure."
    LURES_SKIPPED="${LURES_SKIPPED:+$LURES_SKIPPED,}$l"; continue
  fi
  if [ -n "$real" ] && port_busy "$real"; then
    warn "Port $real is used by another service: leaving out the '$l' decoy until the next update or reconfigure (the redirect would steal its traffic)."
    LURES_SKIPPED="${LURES_SKIPPED:+$LURES_SKIPPED,}$l"; continue
  fi
  KEPT="${KEPT:+$KEPT,}$l"
done
LURES="$KEPT"
# the real ports the redirect service claims, one per kept mail/FTP decoy
REDIRECT_ENABLE=""
lure_on() { [[ ",$LURES," == *",$1,"* ]]; }
# a comma list: the env file is also sourced by bash, where an unquoted space breaks it
lure_on smtp && REDIRECT_ENABLE+=",25"; lure_on pop3 && REDIRECT_ENABLE+=",110"
lure_on imap && REDIRECT_ENABLE+=",143"; lure_on ftp && REDIRECT_ENABLE+=",21"
REDIRECT_ENABLE="${REDIRECT_ENABLE#,}"
D_BAITD="${BAIT_DOMAINS:-$(getv BAIT_DOMAINS "$CONF")}"; D_BAITD="${D_BAITD:-$(getv BAIT_DOMAINS_SKIPPED "$CONF")}"
BAIT_DOMAINS=""; BAIT_DOMAINS_SKIPPED=""
if [ "$PLESK" -eq 1 ] && lure_on bait; then
  ask BAIT_DOMAINS "Plesk domains that get bait files (/.env, /.git/config...), comma separated (or none to clear)" "$D_BAITD"
  clear_none BAIT_DOMAINS
elif [[ ",$LURES_SKIPPED," == *",bait,"* ]]; then
  BAIT_DOMAINS_SKIPPED="$D_BAITD" # the websites wait for the decoy
  clear_none BAIT_DOMAINS_SKIPPED
fi
LURE_BAN="${LURE_BAN:-$(getv LURE_BAN "$CONF")}"; LURE_BAN="${LURE_BAN:-true}"
# ----- companion honeypots (optional third-party daemons the brain tails) -----
# GALAH: LLM-powered web honeypot (0x4D31/galah, built by the release workflow).
# It listens on 127.0.0.1 only: the bait web server hands it the paths no decoy
# answers, at most GALAH_DAILY new paths a day and GALAH_IP_DAILY per IP (a path
# already answered comes from Galah's cache, free). Reuses the shell's AI
# provider: deepseek/openai -> provider "openai" + server URL, claude -> anthropic, ollama -> ollama.
D_GALAH="${GALAH:-$(getv GALAH "$CONF")}"
case "$D_GALAH" in ""|false|no|off|0) D_GALAH=false ;; *) D_GALAH=true ;; esac  # older installs stored a binary path
ask GALAH "Answer unknown web paths with Galah (an LLM)? true/false" "$D_GALAH"
case "$GALAH" in true|yes|on|1) GALAH=true ;; *) GALAH=false ;; esac
PREVIOUS_GALAH_PORT="$(getv GALAH_PORT "$CONF")"; PREVIOUS_GALAH_PORT="${PREVIOUS_GALAH_PORT:-8888}"
GALAH_PORT="${GALAH_PORT:-$(getv GALAH_PORT "$CONF")}"; GALAH_PORT="${GALAH_PORT:-8888}"
GALAH_DAILY="${GALAH_DAILY:-$(getv GALAH_DAILY "$CONF")}"; GALAH_DAILY="${GALAH_DAILY:-200}"
GALAH_IP_DAILY="${GALAH_IP_DAILY:-$(getv GALAH_IP_DAILY "$CONF")}"; GALAH_IP_DAILY="${GALAH_IP_DAILY:-20}"
# GOPOT: tarpit streaming endless fake secrets (ryanolee/go-pot, built by the
# release workflow). It listens on 127.0.0.1 only: the bait web server hands it
# the secrets files its own bait files (with the canary keys) don't cover.
D_GOPOT="${GOPOT:-$(getv GOPOT "$CONF")}"
case "$D_GOPOT" in false|no|off|0) D_GOPOT=false ;; *) D_GOPOT=true ;; esac  # on by default; older installs stored a binary path
ask GOPOT "Hold secret thieves in the go-pot tarpit? true/false" "$D_GOPOT"
case "$GOPOT" in true|yes|on|1) GOPOT=true ;; *) GOPOT=false ;; esac
GOPOT_PORT="${GOPOT_PORT:-$(getv GOPOT_PORT "$CONF")}"; GOPOT_PORT="${GOPOT_PORT:-8089}"
if [ "$GALAH" = true ] && port_busy "$GALAH_PORT"; then
  GALAH_LISTENERS="$(ss -Hltnp "sport = :$GALAH_PORT" 2>/dev/null || true)"
  if [ "$GALAH_PORT" = "$PREVIOUS_GALAH_PORT" ] \
      && systemctl is-active --quiet atlas-ice-galah 2>/dev/null \
      && printf '%s\n' "$GALAH_LISTENERS" | grep -q 'atlas-ice-galah'; then
    info "Port $GALAH_PORT is held by the running Galah service; it will be restarted during installation."
  else
    warn "Port $GALAH_PORT is in use: Galah may fail to start. Run 'ss -ltnp sport = :$GALAH_PORT' to identify the listener."
  fi
fi
if [ "$GOPOT" = true ] && ! systemctl is-active --quiet atlas-ice-gopot 2>/dev/null; then
  port_busy "$GOPOT_PORT" && warn "Port $GOPOT_PORT is in use: the go-pot companion may fail to start."
fi
BAIT_AWS_KEY_ID="${BAIT_AWS_KEY_ID:-$(getv BAIT_AWS_KEY_ID "$SECRETS")}"
BAIT_AWS_SECRET="${BAIT_AWS_SECRET:-$(getv BAIT_AWS_SECRET "$SECRETS")}"
BAIT_AI_KEY="${BAIT_AI_KEY:-$(getv BAIT_AI_KEY "$SECRETS")}"; BAIT_AI_KEY="${BAIT_AI_KEY:-sk-proj-$(rand 40)}"
# the other bait keys, fresh per install so no two honeypots share one
BAIT_ANTHROPIC_KEY="${BAIT_ANTHROPIC_KEY:-$(getv BAIT_ANTHROPIC_KEY "$SECRETS")}"; BAIT_ANTHROPIC_KEY="${BAIT_ANTHROPIC_KEY:-sk-ant-api03-$(rand 64)}"
BAIT_DEEPSEEK_KEY="${BAIT_DEEPSEEK_KEY:-$(getv BAIT_DEEPSEEK_KEY "$SECRETS")}"; BAIT_DEEPSEEK_KEY="${BAIT_DEEPSEEK_KEY:-sk-$(rand 32)}"
BAIT_HF_TOKEN="${BAIT_HF_TOKEN:-$(getv BAIT_HF_TOKEN "$SECRETS")}"; BAIT_HF_TOKEN="${BAIT_HF_TOKEN:-hf_$(rand 34)}"
BAIT_GH_TOKEN="${BAIT_GH_TOKEN:-$(getv BAIT_GH_TOKEN "$SECRETS")}"; BAIT_GH_TOKEN="${BAIT_GH_TOKEN:-ghp_$(rand 36)}"
# the secret every visitor's own bait passwords are made from (baitpw.go): never replaced,
# or the ones already taken would no longer be recognized
BAIT_SEED="${BAIT_SEED:-$(getv BAIT_SEED "$SECRETS")}"; BAIT_SEED="${BAIT_SEED:-$(rand 40)}"
# the bitcoin decoy's wallet: passphrases (current, old) and a BIP39 seed, per install
BTC_WALLET_PASS="${BTC_WALLET_PASS:-$(getv BTC_WALLET_PASS "$SECRETS")}"; BTC_WALLET_PASS="${BTC_WALLET_PASS:-Bk0ff1ce-$(rand 8),Bk0ff1ce-$(rand 6)}"
# quoted in secrets.env (it has spaces, so `. secrets.env` would break on it): read without the quotes
BTC_SEED_WORDS="${BTC_SEED_WORDS:-$(getv BTC_SEED_WORDS "$SECRETS" | tr -d '"')}"
[ -n "$BTC_SEED_WORDS" ] || BTC_SEED_WORDS="$(python3 -I "$SRC/scripts/bip39.py" "$SRC/scripts/bip39-english.txt" 2>/dev/null || true)"
# ----- tracking addresses in the stolen client lists (optional, off by default)
D_TRACK="${TRACK_DOMAIN:-$(getv TRACK_DOMAIN "$CONF")}"
if lure_on bait; then
  ask TRACK_DOMAIN "A domain of yours with a catch-all mailbox, for tracking addresses in the fake client lists (or none to turn off)" "$D_TRACK"
  clear_none TRACK_DOMAIN
else
  TRACK_DOMAIN="$D_TRACK"
fi
[ -z "$TRACK_DOMAIN" ] || [[ "$TRACK_DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || die "TRACK_DOMAIN is not a domain name: $TRACK_DOMAIN"
# ----- AbuseIPDB (optional): report attackers from their dossier, or automatically on ban
D_ABUSE="${ABUSEIPDB_KEY:-$(getv ABUSEIPDB_KEY "$SECRETS")}"
ask_secret ABUSEIPDB_KEY "AbuseIPDB API key, free at abuseipdb.com (or none to clear)" "$D_ABUSE"
clear_none ABUSEIPDB_KEY
D_AAUTO="${ABUSEIPDB_AUTO:-$(getv ABUSEIPDB_AUTO "$CONF")}"; D_AAUTO="${D_AAUTO:-false}"
ABUSEIPDB_AUTO=false
if [ -n "$ABUSEIPDB_KEY" ]; then
  ask ABUSEIPDB_AUTO "Report every banned attacker to AbuseIPDB automatically (true/false)" "$D_AAUTO"
fi
ABUSEIPDB_DAILY="$(getv ABUSEIPDB_DAILY "$CONF")"; ABUSEIPDB_DAILY="${ABUSEIPDB_DAILY:-200}"

# ----- URLhaus (optional): share the malware URLs attackers try to download
# only on a click in the dossier; without the Auth-Key nothing is asked or sent
D_UHK="${URLHAUS_KEY:-$(getv URLHAUS_KEY "$SECRETS")}"
ask_secret URLHAUS_KEY "URLhaus Auth-Key, free at auth.abuse.ch (or none to clear)" "$D_UHK"
clear_none URLHAUS_KEY
URLHAUS_DAILY="$(getv URLHAUS_DAILY "$CONF")"; URLHAUS_DAILY="${URLHAUS_DAILY:-100}"

# ----- Spamhaus and Netcraft (optional): the lab's other two reports, one click each
D_SPK="${SPAMHAUS_KEY:-$(getv SPAMHAUS_KEY "$SECRETS")}"
ask_secret SPAMHAUS_KEY "Spamhaus submission key, free at auth.spamhaus.org (or none to clear)" "$D_SPK"
clear_none SPAMHAUS_KEY
NETCRAFT_EMAIL="${NETCRAFT_EMAIL:-$(getv NETCRAFT_EMAIL "$CONF")}"

# ----- where the internet reaches the dashboard, for the alarms of Canarytokens (not asked: Settings)
PUBLIC_URL="${PUBLIC_URL:-$(getv PUBLIC_URL "$CONF")}"
[ -z "$PUBLIC_URL" ] || [[ "$PUBLIC_URL" =~ ^https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._/-]{0,200})?$ ]] || die "PUBLIC_URL is not a web address such as https://ice.example.com: $PUBLIC_URL"

if [ "$PLESK" -eq 1 ]; then
  ask DASH_DOMAIN "Plesk domain for the dashboard (must exist, HTTPS on; or none to clear)" "$D_DOMAIN"
  clear_none DASH_DOMAIN
else
  DASH_DOMAIN=""
fi
DASH_LAN="${DASH_LAN:-$(getv DASH_LAN "$CONF")}"; DASH_LAN="${DASH_LAN:-false}"
[ "$PLESK" -eq 1 ] || ask DASH_LAN "Open the dashboard to your local network, with its password but no encryption (true/false)" "$DASH_LAN"
[ "$DASH_LAN" = true ] || DASH_LAN=false
ask NODE_NAME "Node name shown on the dashboard" "$D_NODE"
ask AUTO_UPDATE "Update automatically from GitHub releases (true/false)" "$D_AUTO"
D_PUBLIC="${PUBLIC_PAGE:-$(getv PUBLIC_PAGE "$CONF")}"; D_PUBLIC="${D_PUBLIC:-false}"
ask PUBLIC_PAGE "Public showcase page, anonymized, at /atlas-ice/public/ (true/false)" "$D_PUBLIC"

TARPIT_STEPS="${TARPIT_STEPS:-$(getv TARPIT_STEPS "$CONF")}"; TARPIT_STEPS="${TARPIT_STEPS:-10s,30s,60s}"
DASH_PORT="$(getv DASH_PORT "$CONF")"; DASH_PORT="${DASH_PORT:-8090}"
DASH_USER="$(getv DASH_USER "$CONF")"; DASH_USER="${DASH_USER:-admin}"
DASH_PASS="$(getv DASH_PASS "$SECRETS")"; DASH_PASS="${DASH_PASS:-$(rand 16)}"
CS_MACHINE_PASSWORD="$(getv CS_MACHINE_PASSWORD "$SECRETS")"; CS_MACHINE_PASSWORD="${CS_MACHINE_PASSWORD:-$(rand 40)}"
CS_BOUNCER_KEY="$(getv CS_BOUNCER_KEY "$SECRETS")"; CS_BOUNCER_KEY="${CS_BOUNCER_KEY:-$(rand 40)}"
REPORT_TOKEN="$(getv REPORT_TOKEN "$SECRETS")"  # made by `atlas-ice report-token`; kept on reconfigure
READ_TOKEN_SHA256="$(getv READ_TOKEN_SHA256 "$SECRETS")"  # made by `atlas-ice token new`
HOME_LAT="$(getv HOME_LAT "$CONF")"; HOME_LON="$(getv HOME_LON "$CONF")"
# reads the real logs of this server as root, for the Perimeter deck
PERIMETER="${PERIMETER:-$(getv PERIMETER "$CONF")}"; [ "$PERIMETER" = false ] || PERIMETER=true
BAN_DURATION="$(getv BAN_DURATION "$CONF")"; BAN_AFTER_CMDS="$(getv BAN_AFTER_CMDS "$CONF")"
BAN_ON_SESSION_END="$(getv BAN_ON_SESSION_END "$CONF")"; GEO="$(getv GEO "$CONF")"
SIEM_EXPORT="$(getv SIEM_EXPORT "$CONF")"
HUMAN_BAN="$(getv HUMAN_BAN "$CONF")"; ICE_COMMENTS="$(getv ICE_COMMENTS "$CONF")"; SESSION_IDLE_MIN="$(getv SESSION_IDLE_MIN "$CONF")"
SHELL_PASSWORD_REALISM="${SHELL_PASSWORD_REALISM:-$(getv SHELL_PASSWORD_REALISM "$CONF")}"
OUT_MAX="${OUT_MAX:-$(getv OUT_MAX "$CONF")}"; SESSION_OUT_MAX="${SESSION_OUT_MAX:-$(getv SESSION_OUT_MAX "$CONF")}"

# ---------------------------------------------------------------- CrowdSec
if ! command -v cscli >/dev/null; then
  info "Installing CrowdSec (official repository)"
  # Our own LAPI port, so it never collides with Plesk or other services on 8080.
  mkdir -p /etc/crowdsec
  cat > /etc/crowdsec/config.yaml.local <<'EOF'
api:
  server:
    listen_uri: 127.0.0.1:8099
EOF
  curl -fsSL https://install.crowdsec.net | sh
  apt-get install -y crowdsec
else
  info "CrowdSec already installed: reusing it"
fi
CS_LISTEN="$(cscli config show --key Config.API.Server.ListenURI 2>/dev/null | tr -d '"' || true)"
CS_LISTEN="${CS_LISTEN:-127.0.0.1:8099}"
CS_URL="http://${CS_LISTEN/0.0.0.0/127.0.0.1}"

cscli hub update >/dev/null
cscli collections install crowdsecurity/linux crowdsecurity/sshd >/dev/null
mkdir -p /etc/crowdsec/acquis.d
if [ "$TARPIT_BAN" = true ]; then
  cscli collections install crowdsecurity/endlessh >/dev/null
  install -m 644 "$SRC/config/crowdsec/acquis-atlas-ice.yaml" /etc/crowdsec/acquis.d/atlas-ice.yaml
else
  rm -f /etc/crowdsec/acquis.d/atlas-ice.yaml
fi

cscli machines add atlas-ice-brain --password "$CS_MACHINE_PASSWORD" -f /dev/null --force >/dev/null
cscli bouncers delete atlas-ice-dashboard >/dev/null 2>&1 || true
cscli bouncers add atlas-ice-dashboard -k "$CS_BOUNCER_KEY" >/dev/null

if ! dpkg -s crowdsec-firewall-bouncer-iptables >/dev/null 2>&1 && ! dpkg -s crowdsec-firewall-bouncer-nftables >/dev/null 2>&1; then
  info "Installing the CrowdSec firewall bouncer (iptables, works alongside the Plesk firewall)"
  apt-get install -y crowdsec-firewall-bouncer-iptables
fi
FWB=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
if [ -f "$FWB" ]; then
  sed -i -E "s|^api_url:.*|api_url: $CS_URL/|" "$FWB"
fi

# ---------------------------------------------------------------- files
info "Installing ATLAS//ICE files"
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$STATE" --shell /usr/sbin/nologin "$SVC_USER"
# the services read their files under $ETC (Beelzebub its YAML): the directory must be theirs to enter
chgrp "$SVC_USER" "$ETC" "$ETC/beelzebub" "$ETC/beelzebub/services"
chmod 750 "$ETC" "$ETC/beelzebub" "$ETC/beelzebub/services"
install -d -m 755 "$PREFIX" "$PREFIX/releases"
install -d -m 750 -o "$SVC_USER" -g "$SVC_USER" "$LOGDIR" "$LOGDIR/tarpit" "$LOGDIR/shell" "$LOGDIR/lures" "$STATE"

REL="$PREFIX/releases/$ATLAS_VERSION"
if [ "$(readlink -f "$SRC")" != "$(readlink -f "$REL" 2>/dev/null || echo "$REL")" ]; then
  rm -rf "$REL"; mkdir -p "$REL"; cp -a "$SRC/." "$REL/"
fi
chmod 755 "$REL"/bin/* "$REL"/scripts/*.sh "$REL/install.sh" "$REL/uninstall.sh"
PREV="$(readlink -f "$PREFIX/current" 2>/dev/null || true)"
[ -n "$PREV" ] && [ "$PREV" != "$REL" ] && ln -sfn "$PREV" "$PREFIX/previous"
ln -sfn "$REL" "$PREFIX/current"
ln -sfn "$PREFIX/current/scripts/atlas-ice.sh" /usr/local/bin/atlas-ice

# Beelzebub config: keep the user's edits to the two shell files, rewrite only the managed lines,
# then activate the right one (AI or canned answers) as services/ssh.yaml.
install -m 640 -g "$SVC_USER" "$SRC/config/beelzebub/beelzebub.yaml" "$ETC/beelzebub/beelzebub.yaml"
install -m 640 -g "$SVC_USER" "$SRC/config/machine.json" "$ETC/machine.json"
for f in ssh-ai.yaml ssh-static.yaml; do
  [ -f "$ETC/beelzebub/$f" ] || install -m 640 -g "$SVC_USER" "$SRC/config/beelzebub/$f" "$ETC/beelzebub/$f"
done
AIY="$ETC/beelzebub/ssh-ai.yaml"
# fixed answers to scanners' first questions: a managed block, replaced on
# every run, injected into both shells (the AI one and the canned-answers one)
for y in "$AIY" "$ETC/beelzebub/ssh-static.yaml"; do
  sed -i '/# BEGIN ATLAS-ICE RECON/,/# END ATLAS-ICE RECON/d' "$y"
  sed -i "/^commands:/r $SRC/config/beelzebub/ssh-recon.yaml" "$y"
  # before v1.23.0 a shell connection was cut after 15 minutes, whatever it was doing
  sed -i -E 's/^(deadlineTimeoutSeconds:) 900$/\1 3600/' "$y"
done
if [ "$AI_PROVIDER" != none ]; then
  case "$AI_PROVIDER" in ollama) BZ_PROVIDER=ollama ;; claude) BZ_PROVIDER=anthropic ;; *) BZ_PROVIDER=openai ;; esac
  grep -q '^  host:' "$AIY" || sed -i -E 's|^(  llmModel:.*)$|\1\n  host: ""|' "$AIY"
  # configs from before v1.3.0: old LLM rate limit, no hardware facts in the prompt
  sed -i -E 's/^(  rateLimitRequests:) 10$/\1 30/' "$AIY"
  # the machine profile the prompt must keep consistent: the region between
  # "The current user is root" and the NOTES_FOR_AUTOMATION line is managed text,
  # regenerated by scripts/gen-machine.py into config/beelzebub/ssh-facts.txt
  if grep -q 'The current user is root, home is /root' "$AIY" && grep -q 'NOTES_FOR_AUTOMATION.md exists' "$AIY"; then
    awk -v f="$SRC/config/beelzebub/ssh-facts.txt" '
      /^    The current user is root/ {
        print
        while ((getline l < f) > 0) print l
        skip = 1
        next
      }
      /NOTES_FOR_AUTOMATION\.md exists/ { skip = 0 }
      !skip
    ' "$AIY" > "$AIY.tmp" && [ -s "$AIY.tmp" ] && cat "$AIY.tmp" > "$AIY" && rm -f "$AIY.tmp" || rm -f "$AIY.tmp"
  fi
  sed -i -E \
    -e "s|^(  llmProvider:).*|\1 \"$BZ_PROVIDER\"|" \
    -e "s|^(  llmModel:).*|\1 \"$AI_MODEL\"|" \
    -e "s|^(  host:).*|\1 \"$AI_HOST\"|" \
    -e "s|^(  inputValidationEnabled:).*|\1 $AI_VALIDATE|" "$AIY"
  ACTIVE="$AIY"
else
  ACTIVE="$ETC/beelzebub/ssh-static.yaml"
fi
rm -f "$ETC/beelzebub/services/"*.yaml
sed -E "s|^address: .*|address: \":$SHELL_PORT\"|" "$ACTIVE" > "$ETC/beelzebub/services/ssh.yaml"
# Up to v1.23 telnet.yaml was a list of fixed replies that gave the decoy away (a literal "$1", no ps,
# "sh: not found" to every chain). Replace such a copy with the router's, and keep it alongside.
TY="$ETC/beelzebub/telnet.yaml"
if [ -f "$TY" ] && grep -q 'ATLAS//ICE fake IoT device on Telnet' "$TY" && ! grep -q AtlasRouter "$TY"; then
  cp -a "$TY" "$TY.pre-router"
  install -m 640 -g "$SVC_USER" "$SRC/config/beelzebub/telnet.yaml" "$TY"
fi
for f in telnet mcp; do
  [ -f "$ETC/beelzebub/$f.yaml" ] || install -m 640 -g "$SVC_USER" "$SRC/config/beelzebub/$f.yaml" "$ETC/beelzebub/$f.yaml"
done
if lure_on telnet; then
  sed -E "s|^address: .*|address: \":$TELNET_PORT\"|" "$ETC/beelzebub/telnet.yaml" > "$ETC/beelzebub/services/telnet.yaml"
fi
if lure_on mcp; then
  sed -E "s|^address: .*|address: \":$MCP_PORT\"|" "$ETC/beelzebub/mcp.yaml" > "$ETC/beelzebub/services/mcp.yaml"
fi
chgrp -R "$SVC_USER" "$ETC/beelzebub"
chmod 640 "$ETC/beelzebub"/*.yaml "$ETC/beelzebub/services/"*.yaml
chmod 750 "$ETC/beelzebub" "$ETC/beelzebub/services"

# --------------------------------------------------------- companion honeypots
# Galah and go-pot are third-party daemons; the brain only tails their logs.
GALAH_ON=false
if [ "$GALAH" = true ] && [ "$AI_PROVIDER" = none ]; then
  warn "Galah needs an LLM but AI_PROVIDER=none: it stays off."
elif [ "$GALAH" = true ] && [ ! -x "$REL/bin/atlas-ice-galah" ]; then
  warn "This release has no Galah binary: it stays off."
elif [ "$GALAH" = true ]; then
  GALAH_ON=true
fi
rm -f /usr/local/bin/atlas-ice-galah  # installs before 1.14 copied a user-built binary there
if [ "$GALAH_ON" = true ]; then
  install -d -m 750 -o "$SVC_USER" -g "$SVC_USER" /var/log/atlas-ice/galah
  # the machine profile gives Galah the same server every other lure describes
  G_HOST="$(python3 -I -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d["fqdn"])' "$SRC/config/machine.json" 2>/dev/null || echo localhost)"
  G_OS="$(python3 -I -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d["os"]["pretty"])' "$SRC/config/machine.json" 2>/dev/null || echo Ubuntu)"
  sed -E "s|__GALAH_PORT__|$GALAH_PORT|g; s|__MACHINE_FQDN__|$G_HOST|g; s|__MACHINE_OS__|$G_OS|g" "$SRC/config/galah.yaml" > "$ETC/galah.yaml"
  chmod 640 "$ETC/galah.yaml"; chgrp "$SVC_USER" "$ETC/galah.yaml"
  # map the shell's AI settings onto galah's LLM_* variables
  case "$AI_PROVIDER" in
    ollama)   G_PROV=ollama;  G_URL="http://127.0.0.1:11434" ;;
    deepseek) G_PROV=openai;  G_URL="https://api.deepseek.com/v1" ;;
    claude)   G_PROV=anthropic; G_URL="" ;;
    *)        G_PROV=openai;  G_URL="$AI_BASE_URL" ;;
  esac
  printf '%s\n' "LLM_PROVIDER=$G_PROV" "LLM_MODEL=$AI_MODEL" "LLM_API_KEY=$OPEN_AI_SECRET_KEY" "LLM_SERVER_URL=$G_URL" "LLM_REASONING=$AI_REASONING" > "$ETC/galah.env"
  chmod 640 "$ETC/galah.env"; chgrp "$SVC_USER" "$ETC/galah.env"
fi
GOPOT_ON=false
if [ "$GOPOT" = true ] && [ -x "$REL/bin/atlas-ice-gopot" ] && lure_on bait; then
  GOPOT_ON=true
elif [ "$GOPOT" = true ]; then
  warn "go-pot needs the bait lure and a release with its binary: it stays off."
fi
rm -f /usr/local/bin/atlas-ice-gopot  # installs before 1.14 copied a user-built binary there
if [ "$GOPOT_ON" = true ]; then
  install -d -m 750 -o "$SVC_USER" -g "$SVC_USER" /var/log/atlas-ice/gopot
  sed -E "s|__GOPOT_PORT__|$GOPOT_PORT|g" "$SRC/config/gopot.yml" > "$ETC/gopot.yml"
  chmod 640 "$ETC/gopot.yml"; chgrp "$SVC_USER" "$ETC/gopot.yml"
fi

# Local model: Ollama on 127.0.0.1 only, with CPU and memory limits so websites stay fast.
if [ "$AI_PROVIDER" = ollama ]; then
  if ! command -v ollama >/dev/null && [ "${OLLAMA_INSTALL:-no}" = yes ]; then
    info "Installing Ollama"
    curl -fsSL https://ollama.com/install.sh | sh
  fi
  if command -v ollama >/dev/null; then
    mkdir -p /etc/systemd/system/ollama.service.d
    printf '%s\n' "# Added by ATLAS//ICE: keep the local model polite on a shared server." "[Service]" \
      "Environment=OLLAMA_HOST=127.0.0.1:11434" "Environment=OLLAMA_KEEP_ALIVE=30m" "CPUQuota=50%" "MemoryMax=4G" \
      > /etc/systemd/system/ollama.service.d/atlas-ice.conf
    systemctl daemon-reload
    systemctl enable ollama >/dev/null 2>&1 || true
    systemctl restart ollama || warn "Ollama did not start: check 'journalctl -u ollama'."
    for _ in 1 2 3 4 5 6 7 8 9 10; do curl -fsS http://127.0.0.1:11434/api/version >/dev/null 2>&1 && break; sleep 2; done
    info "Downloading the model $AI_MODEL (can take a few minutes)"
    ollama pull "$AI_MODEL" || warn "Could not download $AI_MODEL: run 'ollama pull $AI_MODEL' later."
  else
    warn "Ollama is not installed: the fake shell answers 'command not found' until it is (https://ollama.com)."
  fi
fi

umask 077
OLD_CONF="$(cat "$CONF" 2>/dev/null || true)"
cat > "$CONF" <<EOF
# ATLAS//ICE settings. After editing run "sudo atlas-ice reconfigure"; a few only need "sudo atlas-ice restart" (see the manual, Settings).
TARPIT_PORT=$TARPIT_PORT
SHELL_PORT=$SHELL_PORT
SHELL_ADMIT_AFTER=$SHELL_ADMIT_AFTER
SHELL_PASSWORD_REALISM=${SHELL_PASSWORD_REALISM:-true}
# fake shell machine profile + persisted state (accounts, AI-answer cache)
ATLAS_MACHINE_JSON=$ETC/machine.json
ATLAS_STATE_DIR=/var/lib/atlas-ice/shell
ALLOWLIST=$ALLOWLIST
DASH_DOMAIN=$DASH_DOMAIN
NODE_NAME=$NODE_NAME
AUTO_UPDATE=$AUTO_UPDATE
PERIMETER=$PERIMETER
LURES=$LURES
LURES_SKIPPED=$LURES_SKIPPED
LURE_BAN=$LURE_BAN
BAIT_DOMAINS=$BAIT_DOMAINS
BAIT_DOMAINS_SKIPPED=$BAIT_DOMAINS_SKIPPED
LURE_HTTP_PORT=$LURE_HTTP_PORT
LURE_ES_PORT=$LURE_ES_PORT
LURE_ETH_PORT=$LURE_ETH_PORT
LURE_REDIS_PORT=$LURE_REDIS_PORT
TELNET_PORT=$TELNET_PORT
MCP_PORT=$MCP_PORT
LURE_OLLAMA_PORT=$LURE_OLLAMA_PORT
LURE_VECTOR_PORT=$LURE_VECTOR_PORT
LURE_DOCKER_PORT=$LURE_DOCKER_PORT
LURE_WEBLOGIC_PORT=$LURE_WEBLOGIC_PORT
LURE_PULSAR_PORT=$LURE_PULSAR_PORT
LURE_BTC_PORT=$LURE_BTC_PORT
LURE_SMTP_PORT=$LURE_SMTP_PORT
LURE_POP3_PORT=$LURE_POP3_PORT
LURE_IMAP_PORT=$LURE_IMAP_PORT
LURE_FTP_PORT=$LURE_FTP_PORT
LURE_ADB_PORT=$LURE_ADB_PORT
REDIRECT_ENABLE=$REDIRECT_ENABLE
GALAH=$GALAH
GALAH_PORT=$GALAH_PORT
GALAH_DAILY=$GALAH_DAILY
GALAH_IP_DAILY=$GALAH_IP_DAILY
GALAH_URL=$([ "$GALAH_ON" = true ] && echo "http://127.0.0.1:$GALAH_PORT")
GOPOT=$GOPOT
GOPOT_PORT=$GOPOT_PORT
GOPOT_URL=$([ "$GOPOT_ON" = true ] && echo "http://127.0.0.1:$GOPOT_PORT")
ABUSEIPDB_AUTO=$ABUSEIPDB_AUTO
ABUSEIPDB_DAILY=$ABUSEIPDB_DAILY
URLHAUS_DAILY=$URLHAUS_DAILY
NETCRAFT_EMAIL=$NETCRAFT_EMAIL
PUBLIC_URL=$PUBLIC_URL
QUICKSAND=$QUICKSAND
TARPIT_STEPS=$TARPIT_STEPS
TARPIT_BAN=$TARPIT_BAN
AI_PROVIDER=$AI_PROVIDER
AI_MODEL=$AI_MODEL
AI_BASE_URL=$AI_BASE_URL
AI_REASONING=$AI_REASONING
AI_VALIDATE=$AI_VALIDATE
PUBLIC_PAGE=$PUBLIC_PAGE
LISTEN=127.0.0.1:$DASH_PORT
DASH_LAN=$DASH_LAN
DASH_PORT=$DASH_PORT
DASH_USER=$DASH_USER
HOME_LAT=${HOME_LAT:-43.46}
HOME_LON=${HOME_LON:-11.88}
BAN_DURATION=${BAN_DURATION:-24h}
BAN_AFTER_CMDS=${BAN_AFTER_CMDS:-6}
BAN_ON_SESSION_END=${BAN_ON_SESSION_END:-true}
HUMAN_BAN=${HUMAN_BAN:-false}
ICE_COMMENTS=${ICE_COMMENTS:-true}
SIEM_EXPORT=${SIEM_EXPORT:-off}
SESSION_IDLE_MIN=${SESSION_IDLE_MIN:-15}
GEO=${GEO:-ip-api}
CS_URL=$CS_URL
ATLAS_REPO=$REPO
OUT_MAX=${OUT_MAX:-131072}
SESSION_OUT_MAX=${SESSION_OUT_MAX:-524288}
# seconds the fake machine has been up when a session starts; keep in step with
# config/machine.json boot_age_seconds (the session-template patch reads it)
ATLAS_BOOT_AGE_SEC=$(python3 -c "import json;print(json.load(open('$SRC/config/machine.json'))['boot_age_seconds'])" 2>/dev/null || echo 4073000)
ATLAS_CANARY_DIR=$ETC/canary
ATLAS_FAKEFS_SEED=$ETC/fakefs-seed.json
TRACK_DOMAIN=$TRACK_DOMAIN
EOF
# keys this installer does not write were added by hand: keep them
BY_HAND="$(printf '%s\n' "$OLD_CONF" | awk -F= 'NR == FNR { ours[$1] = 1; next } /^[A-Za-z_][A-Za-z0-9_]*=/ && !($1 in ours)' "$CONF" -)"
[ -z "$BY_HAND" ] || printf '# added by hand\n%s\n' "$BY_HAND" >> "$CONF"
cat > "$SECRETS" <<EOF
OPEN_AI_SECRET_KEY=$OPEN_AI_SECRET_KEY
DASH_PASS=$DASH_PASS
CS_MACHINE_ID=atlas-ice-brain
CS_MACHINE_PASSWORD=$CS_MACHINE_PASSWORD
CS_BOUNCER_KEY=$CS_BOUNCER_KEY
BAIT_AWS_KEY_ID=$BAIT_AWS_KEY_ID
BAIT_AWS_SECRET=$BAIT_AWS_SECRET
BAIT_AI_KEY=$BAIT_AI_KEY
BAIT_ANTHROPIC_KEY=$BAIT_ANTHROPIC_KEY
BAIT_DEEPSEEK_KEY=$BAIT_DEEPSEEK_KEY
BAIT_HF_TOKEN=$BAIT_HF_TOKEN
BAIT_GH_TOKEN=$BAIT_GH_TOKEN
BAIT_SEED=$BAIT_SEED
BTC_WALLET_PASS=$BTC_WALLET_PASS
BTC_SEED_WORDS="$BTC_SEED_WORDS"
ABUSEIPDB_KEY=$ABUSEIPDB_KEY
URLHAUS_KEY=$URLHAUS_KEY
SPAMHAUS_KEY=$SPAMHAUS_KEY
REPORT_TOKEN=$REPORT_TOKEN
READ_TOKEN_SHA256=$READ_TOKEN_SHA256
EOF
umask 022
chown root:"$SVC_USER" "$CONF" "$SECRETS"; chmod 640 "$CONF"; chmod 600 "$SECRETS"

# Canary SSH keys: throwaway pairs the fake filesystem serves as /root/.ssh/id_*.
# Fresh per install so a key published from one honeypot never implicates another.
if command -v ssh-keygen >/dev/null; then
  install -d -m 750 -g "$SVC_USER" "$ETC/canary"
  [ -s "$ETC/canary/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C "root@backup-office" -f "$ETC/canary/id_ed25519" </dev/null || true
  [ -s "$ETC/canary/id_rsa" ] || ssh-keygen -q -t rsa -b 3072 -N "" -C "root@backup-office" -f "$ETC/canary/id_rsa" </dev/null || true
  chgrp "$SVC_USER" "$ETC/canary"/* 2>/dev/null; chmod 640 "$ETC/canary"/* 2>/dev/null
fi

# AI keys in the fake shell (/srv/app/.env, ~/.config/ai_keys.txt...), the same
# per-install keys the web bait files hand out
BAIT_AI_KEY="$BAIT_AI_KEY" BAIT_ANTHROPIC_KEY="$BAIT_ANTHROPIC_KEY" BAIT_DEEPSEEK_KEY="$BAIT_DEEPSEEK_KEY" BAIT_HF_TOKEN="$BAIT_HF_TOKEN" \
  BAIT_AWS_KEY_ID="$BAIT_AWS_KEY_ID" BAIT_AWS_SECRET="$BAIT_AWS_SECRET" \
  BTC_WALLET_PASS="$BTC_WALLET_PASS" BTC_SEED_WORDS="$BTC_SEED_WORDS" \
  python3 -I "$SRC/scripts/fakefs_seed.py" "$ETC/fakefs-seed.json" && chgrp "$SVC_USER" "$ETC/fakefs-seed.json" \
  || warn "Could not write the fake shell's key files: it keeps its built-in layout."

install -m 644 "$SRC/config/logrotate-atlas-ice" /etc/logrotate.d/atlas-ice
install -m 644 "$SRC/config/tmpfiles-atlas-ice.conf" /etc/tmpfiles.d/atlas-ice.conf
for u in "$SRC"/systemd/*; do install -m 644 "$u" /etc/systemd/system/; done
systemctl daemon-reload

# ---------------------------------------------------------------- start
info "Starting services"
systemctl reload-or-restart crowdsec
systemctl enable --now crowdsec-firewall-bouncer >/dev/null 2>&1 || true
systemctl restart crowdsec-firewall-bouncer || warn "Firewall bouncer did not restart: check 'journalctl -u crowdsec-firewall-bouncer'."
for u in "${UNITS[@]}"; do systemctl enable "$u" >/dev/null 2>&1; systemctl restart "$u"; done
if lure_on maze || lure_on wp || lure_on bait || lure_on es || lure_on eth || lure_on redis || lure_on ollama || lure_on vector || lure_on agentbait || lure_on docker || lure_on weblogic || lure_on pulsar || lure_on btc || lure_on smtp || lure_on pop3 || lure_on imap || lure_on ftp || lure_on adb; then
  systemctl enable atlas-ice-lures >/dev/null 2>&1; systemctl restart atlas-ice-lures
  UNITS+=(atlas-ice-lures)
else
  systemctl disable --now atlas-ice-lures >/dev/null 2>&1 || true
fi
# the NAT redirect unit claims the real mail/FTP ports for the decoys
if [ -n "$REDIRECT_ENABLE" ]; then
  # restart: "enable --now" does nothing on an active unit, and the decoys or their ports may have changed
  systemctl enable atlas-ice-redirect >/dev/null 2>&1
  systemctl restart atlas-ice-redirect >/dev/null 2>&1 || warn "Redirect unit did not start: the mail/FTP decoys only listen on their high ports."
  UNITS+=(atlas-ice-redirect)
else
  systemctl disable --now atlas-ice-redirect >/dev/null 2>&1 || true
fi
if [ "$GALAH_ON" = true ]; then
  systemctl enable atlas-ice-galah >/dev/null 2>&1; systemctl restart atlas-ice-galah
  UNITS+=(atlas-ice-galah)
else
  systemctl disable --now atlas-ice-galah >/dev/null 2>&1 || true
fi
if [ "$GOPOT_ON" = true ]; then
  systemctl enable atlas-ice-gopot >/dev/null 2>&1; systemctl restart atlas-ice-gopot
  UNITS+=(atlas-ice-gopot)
else
  systemctl disable --now atlas-ice-gopot >/dev/null 2>&1 || true
fi
systemctl enable --now atlas-ice-sync.timer >/dev/null 2>&1
# Settings from the dashboard: the brain asks, a root helper validates and applies
if command -v python3 >/dev/null; then
  python3 -I "$PREFIX/current/scripts/settings.py" status || warn "Could not write the settings status for the dashboard."
  systemctl enable --now atlas-ice-settings.path >/dev/null 2>&1 || warn "Dashboard settings are off: check 'systemctl status atlas-ice-settings.path'."
else
  warn "python3 is missing: the dashboard Settings panel stays read-only (apt-get install python3)."
fi
# Socket kick: when an IP is banned the root helper closes its sockets with `ss -K`
systemctl enable --now atlas-ice-kick.path >/dev/null 2>&1 || warn "Socket kick for banned IPs is off: check 'systemctl status atlas-ice-kick.path'."
# Perimeter deck: a root helper reads the security logs of the real systems once a minute
if [ "$PERIMETER" = true ] && command -v python3 >/dev/null; then
  systemctl enable --now atlas-ice-perimeter.timer >/dev/null 2>&1 || warn "Perimeter deck is off: check 'systemctl status atlas-ice-perimeter.timer'."
else
  systemctl disable --now atlas-ice-perimeter.timer >/dev/null 2>&1 || true
fi
if [ "$AUTO_UPDATE" = "true" ]; then
  systemctl enable --now atlas-ice-update.timer >/dev/null 2>&1
else
  systemctl disable --now atlas-ice-update.timer >/dev/null 2>&1 || true
fi
"$PREFIX/current/scripts/sync.sh" || warn "First allowlist sync failed (it retries every 5 minutes)."

# ---------------------------------------------------------------- Plesk dashboard
DASH_URL=""
# the dashboard was turned off or moved: take it off the website it was on
if [ "$PLESK" -eq 1 ] && [ -n "$OLD_DOMAIN" ] && [ "$OLD_DOMAIN" != "$DASH_DOMAIN" ]; then
  NG="/var/www/vhosts/system/$OLD_DOMAIN/conf/vhost_nginx.conf"
  if [ -f "$NG" ]; then
    sed -i '/# BEGIN ATLAS-ICE/,/# END ATLAS-ICE/d' "$NG"
    rm -f "$NG.atlas-ice.bak"
    /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$OLD_DOMAIN" >/dev/null 2>&1 || warn "Plesk did not reload $OLD_DOMAIN: the dashboard may still answer there."
  fi
fi
if [ "$PLESK" -eq 1 ] && [ -n "$DASH_DOMAIN" ]; then
  VH="/var/www/vhosts/system/$DASH_DOMAIN/conf"
  if [ -d "$VH" ]; then
    NG="$VH/vhost_nginx.conf"
    touch "$NG"; cp -a "$NG" "$NG.atlas-ice.bak"
    sed -i '/# BEGIN ATLAS-ICE/,/# END ATLAS-ICE/d' "$NG"
    sed "s/__DASH_PORT__/$DASH_PORT/" "$SRC/config/nginx-dashboard.conf" >> "$NG"
    if /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$DASH_DOMAIN" >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
      DASH_URL="https://$DASH_DOMAIN/atlas-ice/"
    else
      warn "Plesk rejected the nginx directives: restoring the previous ones."
      cp -a "$NG.atlas-ice.bak" "$NG"
      /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$DASH_DOMAIN" >/dev/null 2>&1 || true
    fi
  else
    warn "Domain $DASH_DOMAIN not found in Plesk: create it first, then run 'sudo atlas-ice reconfigure'."
  fi
fi

# ---------------------------------------------------------------- bait files on websites
if [ "$PLESK" -eq 1 ]; then
  for d in ${OLD_BAITD//,/ } ${BAIT_DOMAINS//,/ }; do
    NG="/var/www/vhosts/system/$d/conf/vhost_nginx.conf"
    [ -f "$NG" ] || continue
    sed -i '/# BEGIN ATLAS-ICE-BAIT/,/# END ATLAS-ICE-BAIT/d' "$NG"
  done
  BAITED=""
  for d in ${BAIT_DOMAINS//,/ }; do
    VH="/var/www/vhosts/system/$d/conf"
    if [ ! -d "$VH" ]; then warn "Domain $d not found in Plesk: no bait files there."; continue; fi
    NG="$VH/vhost_nginx.conf"; touch "$NG"; cp -a "$NG" "$NG.atlas-ice-bait.bak"
    sed "s/__LURE_HTTP_PORT__/$LURE_HTTP_PORT/" "$SRC/config/nginx-bait.conf" >> "$NG"
    if /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$d" >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
      BAITED="${BAITED:+$BAITED, }$d"
    else
      warn "Plesk rejected the bait directives for $d: restoring the previous ones."
      cp -a "$NG.atlas-ice-bait.bak" "$NG"; /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$d" >/dev/null 2>&1 || true
    fi
  done
  for d in ${OLD_BAITD//,/ }; do
    [[ ",$BAIT_DOMAINS," == *",$d,"* ]] || /usr/local/psa/admin/sbin/httpdmng --reconfigure-domain "$d" >/dev/null 2>&1 || true
  done
fi

# ---------------------------------------------------------------- Plesk firewall
if [ "$PLESK" -eq 1 ]; then
  FW_PORTS="$TARPIT_PORT/tcp,$SHELL_PORT/tcp"
  { lure_on maze || lure_on wp || lure_on bait || lure_on agentbait; } && FW_PORTS+=",$LURE_HTTP_PORT/tcp"
  lure_on es && FW_PORTS+=",$LURE_ES_PORT/tcp"
  lure_on eth && FW_PORTS+=",$LURE_ETH_PORT/tcp"
  lure_on redis && FW_PORTS+=",$LURE_REDIS_PORT/tcp"
  lure_on telnet && FW_PORTS+=",$TELNET_PORT/tcp"
  lure_on mcp && FW_PORTS+=",$MCP_PORT/tcp"
  lure_on ollama && FW_PORTS+=",$LURE_OLLAMA_PORT/tcp"
  lure_on vector && FW_PORTS+=",$LURE_VECTOR_PORT/tcp"
  lure_on docker && FW_PORTS+=",$LURE_DOCKER_PORT/tcp"
  lure_on weblogic && FW_PORTS+=",$LURE_WEBLOGIC_PORT/tcp"
  lure_on pulsar && FW_PORTS+=",$LURE_PULSAR_PORT/tcp"
  lure_on btc && FW_PORTS+=",$LURE_BTC_PORT/tcp"
  # the filter table sees a redirected packet after NAT, on the decoy's high port:
  # allow both, or the default DROP eats every connection to :25/:110/:143/:21
  lure_on smtp && FW_PORTS+=",25/tcp,$LURE_SMTP_PORT/tcp"
  lure_on pop3 && FW_PORTS+=",110/tcp,$LURE_POP3_PORT/tcp"
  lure_on imap && FW_PORTS+=",143/tcp,$LURE_IMAP_PORT/tcp"
  lure_on ftp && FW_PORTS+=",21/tcp,$LURE_FTP_PORT/tcp"
  lure_on adb && FW_PORTS+=",$LURE_ADB_PORT/tcp"
  bash "$REL/scripts/plesk-firewall.sh" open "$FW_PORTS" || warn "Open the trap ports ($FW_PORTS) in Tools & Settings > Firewall."
fi

# ---------------------------------------------------------------- health check
sleep 3
FAILED=()
for u in "${UNITS[@]}"; do systemctl is-active --quiet "$u" || FAILED+=("$u"); done
curl -fsS "http://127.0.0.1:$DASH_PORT/healthz" >/dev/null 2>&1 || FAILED+=("dashboard")
if [ "${#FAILED[@]}" -gt 0 ]; then
  warn "Not running: ${FAILED[*]}. Look at: journalctl -u <service> -n 50"
  [ "$UPGRADE" -eq 1 ] && exit 3
fi

# keep the three most recent releases
ls -1dt "$PREFIX"/releases/*/ 2>/dev/null | tail -n +4 | while read -r old; do
  [ "$(readlink -f "$old")" = "$(readlink -f "$PREFIX/current")" ] || rm -rf "$old"
done

[ "$UPGRADE" -eq 1 ] && { info "Updated to $ATLAS_VERSION."; exit 0; }

NOKEY=""
case "$AI_PROVIDER" in openai|deepseek|claude) [ -n "$OPEN_AI_SECRET_KEY" ] || NOKEY="  (no API key: it answers 'command not found')" ;; esac
cat <<EOF

${c_cyan}=============================== ATLAS//ICE is live ===============================${c_off}
  Version        $ATLAS_VERSION
  Decoys         ${LURES:-none}$( [ -n "${BAITED:-}" ] && echo " · bait files on $BAITED" )
  Tarpit         port $TARPIT_PORT · quicksand $QUICKSAND · bans for tarpit scanners $TARPIT_BAN
  AI shell       port $SHELL_PORT · ${AI_PROVIDER}${AI_MODEL:+ ($AI_MODEL)} · lets in on attempt ${SHELL_ADMIT_AFTER/#0/never}${NOKEY}
  Never banned   ${ALLOWLIST:-nobody}
  Dashboard      ${DASH_URL:-ssh -L $DASH_PORT:127.0.0.1:$DASH_PORT root@this-server, then http://localhost:$DASH_PORT}
$( [ "$DASH_LAN" = true ] && echo "  Local network  http://$(hostname -I 2>/dev/null | awk '{print $1}'):$DASH_PORT" || echo "  Local network  off" )
  Login          $DASH_USER / $DASH_PASS
  Public page    $( [ "$PUBLIC_PAGE" = true ] && echo "${DASH_URL:+${DASH_URL}public/}${DASH_URL:-on, at /public/ of the dashboard}" || echo off )
  Auto-update    $AUTO_UPDATE

  With the Plesk firewall on, the trap ports are opened by its rule "ATLAS ICE traps".
  Useful commands:  atlas-ice status | logs | unban IP
${c_cyan}===================================================================================${c_off}
EOF
