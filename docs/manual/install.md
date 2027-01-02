# Jack in

Install it, keep yourself out of the ban list, take it out again.

[← README](../../README.md) · **next:** [The traps](traps.md)

> **In short:** one command installs everything, and pressing Enter at each question is fine. Do one thing by hand: add your own address to the list that is never banned ([why](#dont-lock-yourself-out)). New here? Read [Start here](start-here.md) first.

[Requirements](#requirements) · [Install](#install) · [Don't lock yourself out](#dont-lock-yourself-out) · [Moving the tarpit to port 22](#moving-the-tarpit-to-port-22) · [Updates](#updates) · [Uninstall](#uninstall) · [Troubleshooting](#troubleshooting)

## Requirements

- Ubuntu 22.04 or 24.04 (amd64 or arm64), with systemd
- root access
- about 450 MB of RAM for the whole stack, or 200 MB if you turn off the AI web answers (Galah)
- for the AI shell, one of: a DeepSeek, OpenAI or Claude API key (set a spending limit), or 2–4 GB of free RAM for a local model with Ollama. Without any, the fake shell uses canned answers
- optional: Plesk, to publish the dashboard on one of your domains over HTTPS

## Install

> [!WARNING]
> **Install ATLAS//ICE on a separate server with no important services or data.** A honeypot is deliberately exposed to attackers. A small rented VPS is a good first choice. A Raspberry Pi can also work if it runs Ubuntu and is on a separate network. Keep the server physically separate and make sure it cannot reach your other machines; the traps must remain reachable by attackers. They run without root on a read-only system, and attacker input is recorded rather than executed. These safeguards lower the risk but cannot remove it. ATLAS//ICE has not had an independent external security assessment.

```bash
curl -fsSL https://raw.githubusercontent.com/canardu1/atlas-ice/main/install.sh | sudo bash
```

The installer asks a few questions (press Enter to accept the default):

| Question | Default |
|----------|---------|
| Tarpit port | `2222` |
| AI shell port | `2223` |
| Quicksand (slower for returning bots) | `true` |
| Ban IPs that scan the tarpit | `false` |
| Never ban these | the IP you are connected from |
| AI for the fake shell | `deepseek` (or `openai`, `claude`, `ollama`, `none`) |
| API key / model | asked only when they apply |
| Plesk domain for the dashboard | none |
| Dashboard on the local network (not asked on Plesk) | `false` |
| Node name | the server's hostname |
| Automatic updates | `true` |

Only the tarpit and AI shell ports are asked: both are fake SSH, so they depend on your real SSH port (see [Moving the tarpit to port 22](#moving-the-tarpit-to-port-22)). The decoy ports and the others can be changed too, without a question for each: set them in `/etc/atlas-ice/atlas-ice.env`, then run `sudo atlas-ice reconfigure`. [Settings](settings.md) lists the decoy ports and their defaults.

Non-interactive install, for scripts:

```bash
curl -fsSL https://raw.githubusercontent.com/canardu1/atlas-ice/main/install.sh \
  | sudo TARPIT_PORT=2222 SHELL_PORT=2223 ALLOWLIST=home.duckdns.org \
         AI_PROVIDER=deepseek OPEN_AI_SECRET_KEY=sk-... bash -s -- --yes
```

### What the installer does

1. Downloads the latest release for your CPU and checks its SHA-256.
2. Installs CrowdSec and its iptables firewall bouncer from the official repository, if they are missing. A fresh CrowdSec gets its local API on `127.0.0.1:8099`, so it never collides with Plesk. An existing CrowdSec is reused as it is.
3. Creates the `atlas-ice` system user and the hardened systemd services (the brain, the tarpit, the shell, the decoys and, if turned on, Galah and go-pot): read-only system, no root, memory limits. A few small helpers do run as root, each for one job: updates, settings, closing connections, port redirects and reading the security logs for the [Perimeter deck](decks.md#perimeter-deck).
4. Registers the brain with CrowdSec, creates the `atlas-ice` allowlist and, with `TARPIT_BAN=true`, adds the tarpit log to CrowdSec.
5. On Plesk, if you gave a domain: adds the dashboard to that domain's nginx directives, then checks the config and rolls back if nginx rejects it.
6. Turns on the allowlist sync (every 5 minutes) and the daily update check.

| Path | Contents |
|------|----------|
| `/opt/atlas-ice/current` | the running release (`previous` points to the one before) |
| `/etc/atlas-ice/atlas-ice.env` | settings |
| `/etc/atlas-ice/secrets.env` | API key, dashboard password, CrowdSec credentials (root only; the decoys and the fake shell do not get the dashboard password or the reporting keys) |
| `/etc/atlas-ice/beelzebub/ssh-ai.yaml` | the AI fake shell and its prompt: edit freely, upgrades keep it, except two managed spots they refresh: the block between `BEGIN/END ATLAS-ICE RECON` (fixed, instant answers to scanners' first questions — `uname`, `ps`, `top`, `nvidia-smi`, `/proc/cpuinfo`, network and the first MySQL checks — so the LLM is not spent on them and cannot contradict itself) and the prompt lines between "The current user is root" and `NOTES_FOR_AUTOMATION.md` (the machine profile it must stay consistent with). The prompt also describes a fake `billing` database, with fixed tables and rows so every connection sees the same bait |
| `/etc/atlas-ice/beelzebub/ssh-static.yaml` | the canned-answers shell used with `AI_PROVIDER=none` |
| `/var/log/atlas-ice/` | trap logs (14 days) |
| `/var/lib/atlas-ice/` | dashboard state, lab notes, reports and samples: include it in your backups |
| `/var/lib/atlas-ice-perimeter/` | what the Perimeter deck reads; only root can write it |

## Don't lock yourself out

A ban blocks every port, the Plesk panel included. To stay safe:

- **Use SSH keys** on your real SSH port. With no failed logins, CrowdSec has nothing to ban you for.
- **Add yourself to the allowlist.** Allowlisted IPs are never banned and stay out of the weekly report, so your own tests show on the dashboard without skewing the numbers. `ALLOWLIST` takes IPs, CIDR ranges and hostnames. A home connection with a changing IP works with a dynamic-DNS name (DuckDNS, No-IP; many routers update it for you). ATLAS//ICE re-resolves it every 5 minutes. A VPN such as Tailscale with a fixed address works too. The server's own addresses are never banned either, so a test you run on the machine itself cannot cut its services off.
- **Test the traps from another network,** such as your phone's hotspot.
- **If you are banned anyway:** bans expire after 24 hours. To get in at once, open your provider's web console (it ignores the firewall) and run `sudo atlas-ice unban YOUR_IP`.

## Moving the tarpit to port 22

Bots knock on port 22 far more than on 2222. To give them the tarpit there:

1. Open a new SSH port in your firewall (in Plesk: *Tools & Settings › Firewall*), for example `52222`.
2. Set `Port 52222` in `/etc/ssh/sshd_config`. On Ubuntu 22.10 and later also run `sudo systemctl disable --now ssh.socket`. Then run `sudo systemctl restart ssh`.
3. **Keep your current session open** and check from a new terminal: `ssh -p 52222 you@server`.
4. Only if it works: `sudo atlas-ice reconfigure` and set the tarpit port to `22`.

## Updates

Once a day the server checks this repository's latest **release**, not the `main` branch, so a test commit never reaches production. When there is a newer one, the server:

1. downloads it and verifies its checksum;
2. installs it next to the running one and switches over;
3. checks that every service is running and the dashboard answers;
4. switches back to the previous version if anything is wrong.

### Publishing a release (maintainers)

On GitHub: *Releases › Draft a new release*, create a new tag such as `v1.0.1`, publish. Or from a terminal:

```bash
git tag v1.0.1 && git push origin v1.0.1
```

The `Release` workflow builds the tarpit, the brain and Beelzebub for amd64 and arm64 and publishes the archives with checksums and Beelzebub's source. To move to a newer Beelzebub, change `versions.env` and tag a release.

Protect this repository like the servers it updates: use 2FA on GitHub and protect `v*` tags.

## Uninstall

```bash
sudo atlas-ice uninstall          # keeps logs and data
sudo atlas-ice uninstall --purge  # deletes them too
```

CrowdSec, and Ollama if the installer added it, stay installed. Remove them with `sudo apt purge crowdsec crowdsec-firewall-bouncer-iptables` and by following Ollama's uninstall guide.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| A service is not running | `journalctl -u atlas-ice-brain -n 50` (or `-tarpit`, `-shell`) |
| No bans appear | `sudo cscli machines list`, `sudo cscli bouncers list`, `systemctl status crowdsec-firewall-bouncer` |
| CrowdSec failed to start during install | something else uses its port: `sudo ss -ltnp \| grep 8099`, then change `listen_uri` in `/etc/crowdsec/config.yaml.local` |
| The traps are unreachable | open the ports in the Plesk firewall or your provider's firewall |
| The AI shell says "command not found" to everything | no or invalid API key, or Ollama not running (`systemctl status ollama`): `sudo atlas-ice reconfigure`, then `atlas-ice logs shell` |
| The globe shows no arcs | geolocation is off or ip-api.com is unreachable from the server |

---

[← README](../../README.md) · **next:** [The traps](traps.md)
