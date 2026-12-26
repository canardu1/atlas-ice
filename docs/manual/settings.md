# Settings and rules

Commands, every setting, and what to keep in mind.

[← README](../../README.md) · [The game](game.md)

[Everyday commands](#everyday-commands) · [Security notes](#security-notes)

## Everyday commands

```text
atlas-ice status        services, auto-update and active bans
atlas-ice logs          follow the brain's log (or: logs tarpit, logs shell, logs lures)
sudo atlas-ice bans     list active bans
sudo atlas-ice unban IP remove a ban
sudo atlas-ice update   update now
sudo atlas-ice report [now]   the weekly report
sudo atlas-ice perimeter [ok]   real systems: details, or mark the changes as yours
sudo atlas-ice reconfigure
sudo atlas-ice uninstall [--purge]
```

Settings live in `/etc/atlas-ice/atlas-ice.env`; run `sudo atlas-ice restart` after editing it.

| Setting | Default | Meaning |
|---------|---------|---------|
| `BAN_AFTER_CMDS` | `6` | commands in the fake shell before a ban: per session, or per IP over all connections for one-off commands (`ssh host cmd`); 200 for an attacker who got onto the second fake server |
| `BAN_ON_SESSION_END` | `true` | ban when a fake-shell session with commands ends |
| `HUMAN_BAN` | `false` | ban a human driving the fake shell as soon as it is spotted; `false` lets it play so you can watch |
| `SESSION_IDLE_MIN` | `15` | close a fake-shell session that has been idle this many minutes (like an sshd `ClientAlive` timeout) |
| `OUT_MAX` | `131072` | bytes of a command's output kept for the live view, the dossier and the replay (128 KB so a 64-CPU `cat /proc/cpuinfo` or a full `ps aux` fits); longer ones are cut at a line boundary and flagged |
| `SESSION_OUT_MAX` | `524288` | total bytes of command output kept per session |
| `BAN_DURATION` | `24h` | how long the brain's bans last |
| `GEO` | `ip-api` | geolocation for the globe (`off` to disable); ip-api.com is free for non-commercial use |
| `HOME_LAT` / `HOME_LON` | `43.46` / `11.88` | where your server sits on the globe |
| `AUTO_UPDATE` | `true` | daily update check |
| `PERIMETER` | `true` | read the security logs of the real systems for the Perimeter deck |
| `LURES` | all | decoys to run: `maze,wp,bait,es,eth,redis,telnet,mcp,ollama,vector,agentbait,docker,weblogic,pulsar,btc,smtp,pop3,imap,ftp,adb` |
| `LURE_BAN` | `true` | ban bots that take the strongest baits |
| `BAIT_DOMAINS` | none | Plesk websites that get the bait files |
| `LURE_HTTP_PORT`, `LURE_ES_PORT`, `LURE_ETH_PORT`, `LURE_REDIS_PORT`, `TELNET_PORT`, `MCP_PORT`, `LURE_OLLAMA_PORT`, `LURE_VECTOR_PORT`, `LURE_DOCKER_PORT`, `LURE_WEBLOGIC_PORT`, `LURE_PULSAR_PORT`, `LURE_BTC_PORT` | 8088, 9200, 8545, 6379, 23, 8000, 11434, 6333, 2375, 7001, 8080, 8332 | decoy ports |
| `LURE_SMTP_PORT`, `LURE_POP3_PORT`, `LURE_IMAP_PORT`, `LURE_FTP_PORT` | 2525, 8110, 8143, 8021 | mail/FTP decoy ports; NAT REDIRECT rules put them on :25, :110, :143, :21 |
| `LURE_ADB_PORT` | 5555 | the fake Android Debug Bridge port (unprivileged: bound directly, no redirect) |
| `GALAH` / `GALAH_PORT` | `false` / `8888` | `true` answers unknown web paths with Galah (needs an AI provider); the port is on 127.0.0.1 only |
| `GALAH_DAILY` / `GALAH_IP_DAILY` | `200` / `20` | new paths sent to Galah per day, and per attacker per day (cached paths are free) |
| `GOPOT` / `GOPOT_PORT` | `true` / `8089` | `false` turns off the go-pot tarpit for secrets files; the port is on 127.0.0.1 only |
| `GALAH_LOG` / `GOPOT_LOG` | `/var/log/atlas-ice/galah/events.jsonl` / `.../gopot/access.log` | where the brain reads the companions' logs (brain env, not asked) |
| `ABUSEIPDB_KEY` | none | AbuseIPDB API key, in `secrets.env`: turns on the report button |
| `REPORT_TOKEN` | none | read-only token for the weekly reports, in `secrets.env`; create it with `sudo atlas-ice report-token` |
| `ABUSEIPDB_AUTO` / `ABUSEIPDB_DAILY` | `false` / `200` | report every banned attacker automatically, at most this many a day |
| `SPAMHAUS_KEY` | empty | Spamhaus submission key (secrets file), for the lab's second report |
| `NETCRAFT_EMAIL` | empty | Goes with every report to Netcraft, which answers there; empty = no reports to Netcraft |
| `URLHAUS_KEY` / `URLHAUS_DAILY` | empty / `100` | URLhaus Auth-Key (secrets file), needed to check and report URLs from a dossier; at most this many URLs sent a day |
| `QUICKSAND` | `true` | slower tarpit for returning bots |
| `SHELL_ADMIT_AFTER` | `3` | the fake shell lets in, whatever the password, the n-th attempt of the same IP or the n-th time the same password is tried from any IP (botnets spread one list over many IPs); once in, an IP gets back in only with the passwords that worked for it, until it stays away for an hour; `0`: only the passwords in its list. The fake SMTP, POP3 and IMAP logins follow the same count (`0`: they never let in) |
| `SHELL_PASSWORD_REALISM` | `true` | after an attacker changes a user's password, that password opens the shell and its older ones are refused; the addresses that changed it get nothing else in. Other bots keep the `SHELL_ADMIT_AFTER` rules. `false`: changed passwords never decide a login. Trade-off: on, a crew sees its takeover stick and comes back with its own password (best for linking); off, it may notice its old password still works |
| `TARPIT_BAN` | `false` | also ban IPs that scan the tarpit (see Quicksand) |
| `AI_PROVIDER` / `AI_MODEL` | `deepseek` / `deepseek-chat` | the model behind the fake shell; change with `sudo atlas-ice reconfigure` |
| `PUBLIC_PAGE` | `false` | anonymized public page at `/atlas-ice/public/` |
| `AI_VALIDATE` | `true` (`false` with Ollama) | the anti prompt-injection check |

## Security notes

- The traps run as an unprivileged user with a read-only system. A trap that gets broken into gets nothing.
- With a cloud model, the AI shell sends what attackers type to DeepSeek or OpenAI. Don't put anything real in its prompt, and set a spending limit on the key.
- The logs hold attackers' IP addresses and everything they typed. Treat them as personal data (GDPR) and don't publish them unredacted.
- `bank_credentials.txt` in the fake shell is fake. You can swap in a canary token (canarytokens.org) to get an email if someone tries to use it.
- The report button only works from the dashboard itself: the brain refuses reports that don't carry the dashboard's own header, so another website can't make your browser send one.
- Never add retaliation (zip bombs, payloads, scans of the attackers). It hurts the owners of infected machines and is illegal in many countries.

---

[← README](../../README.md) · [The game](game.md)
