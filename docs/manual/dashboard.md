# The main deck

The live page: globe, shell, feed, settings and the public version.

[← README](../../README.md) · [The fake shell](fake-shell.md) · **next:** [The decks](decks.md)

> **In short:** the page you will open most. It shows attacks on the fake services as they happen, and you can also change the settings here. High numbers are normal and there is nothing to do. **New here?**, under the globe, explains each number.

[The dashboard](#the-dashboard) · [The globe](#the-globe) · [Time-lapse](#time-lapse) · [Public showcase](#public-showcase)

## The dashboard

The dashboard is built like a terminal from a cyberpunk film: an ASCII banner, a short boot sequence on the first visit of a session (click or press a key to skip; it never plays with reduced motion turned on), ASCII sprites for every species and an ASCII skull when a boss shows up.

![The boot sequence](../images/boot.png)

By default it listens only on `127.0.0.1:8090`, and it asks for a password (`sudo atlas-ice password`).

- **On Plesk:** create a subdomain (for example `ice.example.com`), turn on Let's Encrypt, then give that name to the installer or run `sudo atlas-ice reconfigure`. Open `https://ice.example.com/atlas-ice/`.
- **Anywhere:** use an SSH tunnel, `ssh -L 8090:127.0.0.1:8090 you@server`, then open `http://localhost:8090`.
- **At home, from the same network:** run `sudo atlas-ice reconfigure` and answer `true` to the local network question, or set `DASH_LAN=true` in `/etc/atlas-ice/atlas-ice.env` and run `sudo atlas-ice restart`. Then open `http://<address of the machine>:8090` from any device on that network. A small display or a script can read the same numbers as JSON from `/api/state`, with the same user and password.

`DASH_LAN` is off by default. When it is on, only private IPv4 addresses (such as `192.168.x.x`) get an answer; connections from public addresses are closed at once. The password travels without encryption, so use it only on a network you trust, never forward port 8090 on your router, and leave it off on a rented server, where the private network may be shared with others. If the machine has a firewall, allow port 8090 from your network.

After ten different wrong passwords from one address, that address is refused for ten minutes, even with the right one. Your other addresses are not affected, and neither are the ones in `ALLOWLIST` or an SSH tunnel. If you put your own proxy in front of the dashboard, have it send `X-Real-IP` with the visitor's address: without it, nobody is counted. Behind Cloudflare, the visitor's address is read from the header Cloudflare adds.

Opened without a backend, for example as a static file, the page runs in demo mode with simulated traffic.

Every panel, card, button and field shares one shape: a corner cut at the bottom right, with the border and its glow following the cut (on browsers without `corner-shape`, the boxes are square). Drop-down menus and confirmations use the same theme instead of the browser's own.

The page behaves like a console: each section draws its frame and decodes its title the first time you scroll to it, the botnet family graphs build themselves node by node and pulse now and then, numbers glitch when they change, a ban sends a red wave across the screen and a boss shakes it. With *reduce motion* turned on in the system, all of this is off and everything shows at once.

**The menu.** The same menu is on every page, in the same order, with the page you are on underlined. In ICE City and Braindance it sits behind a **Menu** button, to leave the scene free. The last one, **[Icebreaker](icebreaker.md)**, is there to test your own traps. The square next to the name of the server is green when the page is receiving live data, yellow while it connects (or in the demo), and red if the server stops answering.

**On a phone.** **On this page**, under the menu, jumps to a section. The traps and the Bestiary show the first eight; the button below each opens the rest. In ICE City the sound, color and tower buttons sit behind **View**.

**Fake shell, live.** The fake shell sits next to the globe. When someone is inside, the panel shows **● LIVE** and one tab per attacker: IP, country, SSH client, time inside, and each command with its answer as it happens. Long answers collapse to their first lines behind a "show all" button, and an answer the brain had to cut (over `OUT_MAX`, or past `SESSION_OUT_MAX` for the whole session) is always flagged instead of stopping mid-line. A session quiet for more than 5 minutes is marked *inactive* and does not count in "inside"; a session whose TCP connection is already gone is closed as *connection lost* and one that stays idle past `SESSION_IDLE_MIN` minutes is closed too, so nobody stays "inside" for hours on a dead connection. Scanners that send one command per connection (`ssh host 'cmd'`) appear as one tab per IP, marked *one-off*, until they go quiet for 2 minutes. When nobody is inside, the panel replays the last session and says whose it was, how long ago, and whether that IP is banned. When a session looks like a person typing — an interactive SSH client or human pauses between commands — the tab and the header say **HUMAN** and why. When a new attacker gets in, the panel flashes once and the browser tab title starts with **● LIVE**, so you notice it from another tab; this happens once per IP and at most once a minute. Click an IP to open its dossier. The public page gets an anonymized copy (see [Public showcase](#public-showcase)). With *reduce motion* turned on in the system, there are no flashes, counters or animated replays.

**ICE comments.** Under a command it recognises, the dashboard adds a line of its own, like `ICE> it wiped the history. we kept a copy.` The phrases are written by hand and picked by rules, with no AI. They appear live, in the replay, in the dossier and on the public page, and never reach the attacker. Turn them off in **Settings** or with `ICE_COMMENTS=false`.

**A second server.** From the fake shell, `ssh backup@10.20.0.12` opens a second fake machine, `nas-01`: a Debian file server with 40 TB, the backup archive that never ends, and its own processes, logs and accounts. The key found on the first server opens `backup`; `root` wants the password that is in the first server's files; anything else is refused after three tries. `exit` goes back to the first one. Nothing leaves the real server: both machines are answers from memory, and this one never uses the AI. The live view shows where each command was typed. An attacker who gets there may type 200 commands before a ban (or `BAN_AFTER_CMDS`, if higher), and a shell connection may last an hour. The ban at the end of the session does not change.

**A third server.** On `nas-01`, a mail to `backup` holds the password for `ops` on `vault-01`, the office key vault. Three hints lead there: on the first server, `w` shows `admin` connected to `nas-01` and the command history has the same address; on `nas-01`, the login says there is mail. The vault is sealed and wants three keys out of five. Two of them can be found, one on each server behind the first; with those it stops at 2 of 3, and any other key is refused. There is nothing inside. Like `nas-01`, it is answers from memory: no AI, no connection to anywhere, and the same 200 commands before a ban.

When someone gets there, the private feed says **Third floor** and the dossier *Got as far as vault-01*. The tower in [ICE City](decks.md#ice-city) shows who is on each server. The public page says nothing about the third server: its lines are left out of the live view, the replay and the cards.

**The fake firewall.** The shell's `iptables` remembers its rules. The dossier lists the addresses an attacker let in, under *Authorized in the fake firewall*, each linked to its own dossier. They never reach the public page.

**Settings.** **Settings** at the top of the private dashboard changes what you would otherwise set with `sudo atlas-ice reconfigure`: the AI provider, model and API key, the ban thresholds, the allowlist, AbuseIPDB, the canary tokens and the public page. Keys can be set, replaced or removed, but never read back. The brain runs unprivileged and cannot touch `/etc/atlas-ice`: it only writes a request that `atlas-ice-settings.path` hands to a root helper (`scripts/settings.py`). The helper accepts only those settings, checks every value, updates the config and restarts the services, which takes about a minute. The dashboard password, ports, domain and decoy list stay at the terminal.

**Canary tokens.** The fake `/.env` and `/.aws/credentials` hand out AWS keys. Make a free **AWS API key** token on [canarytokens.org](https://canarytokens.org/nest/) with your email and paste its key ID and secret in Settings: whoever tries the key, wherever they try it, you get an email.

**AI keys in the fake shell.** Key thieves `cat`, `find` and `grep -r` for `.env` files and AI keys first. The fake shell has them where they look: `/srv/app/.env`, `/root/.config/ai_keys.txt`, `/root/.config/litellm/config.yaml`, with the same OpenAI, Anthropic, DeepSeek and Hugging Face keys as the web bait files. Every key is generated per install (secrets file) and none of them names the honeypot; `find /`, `grep -r`/`-l` and `locate` search the whole fake filesystem (patch 0009). `/root/.aws/credentials` and the same `.env` carry the AWS key of the web bait files: the Canarytokens key you set in the dashboard (Settings → Canary tokens), so a thief who tries it from anywhere sets off the alert, or an invented one without it. Saving the settings rewrites these files.

**Tracking addresses (optional, off by default).** Set `TRACK_DOMAIN` (installer or Settings) to a domain of yours with a catch-all mailbox, and the fake client list (`/customers.csv`) and SQL dump each get one client whose address is unique to the visitor, `fatture.<token>@yourdomain`, plus a portal URL with the same token. The feed logs the token when the list is taken; a mail to that address later tells you which attacker sold or used the list.

**Full log.** The event feed keeps the last 40 events; **Full log →** next to it (or `#log` at the end of the dashboard address) opens every event of the last 90 days, newest first. You can search by IP, command, password or country, filter by stage and day, and click an IP for its dossier. New events appear at the top while it is open. **Export** saves everything that matches, not only the rows on screen, as CSV for Excel or as JSON [for a SIEM](siem.md#export-by-hand). The brain writes one file per day in `/var/lib/atlas-ice/events/` and deletes the ones older than 90 days. The log starts with v1.6.0 and stays private.

**What they were after.** The brain reads the goals in the commands each attacker types, with plain rules and no AI: customer data, AI API keys, database credentials, system passwords and SSH keys, persistence, download and run, crypto mining, botnet, covering tracks, reconnaissance, checking for a honeypot (known honeypot names and paths such as `/opt/cowrie`). An attacker can have several. They show in the live panel, in the dossier, and in the weekly report as the number of attackers per goal.

## The globe

Every country is drawn with small dots: the more attacks it sends, the more of its dots light up, and the brighter they get. A column of dots stands on each attacking country, and the seven busiest carry their name and count. When an attack arrives, a wave in the color of its stage crosses the country, a crosshair marks where it came from, and a comet flies to your server: a tarpit catch goes into orbit around the dome, a decoy visit goes into the mast, a ban breaks on the dome. Click a country for its count and its share of the total; drag to turn the globe. On the public page the crosshair names the country only, without coordinates.

The page picks one of four dot densities from the real pixels of your screen (`/globe/0.json` to `/globe/3.json`, 125 to 160 KB each). Opened as a plain file, it draws a coarser map without countries. With *reduce motion* turned on, the globe stays still and only the attacks move.

## Time-lapse

**Time-lapse** on the globe replays the attacks in 30 seconds, from the first one recorded up to 7 days back, with the date and a running count. Busy minutes are spread over the next frames, so no attack is left out. **Record video** does the same and downloads it as a 1280×720 video (MP4 where the browser can make one, WebM otherwise), ready for LinkedIn or a blog post. The brain keeps the positions of the last week in `/var/lib/atlas-ice/timelapse.json`.

![A week of attacks replayed on the globe](../images/timelapse-globe.gif)

## Public showcase

Set `PUBLIC_PAGE=true` (the installer asks) to publish an anonymized, read-only version of the dashboard at `/atlas-ice/public/` on your dashboard domain, with no password. It shows the globe, the counters, the live fake shell, the feed, the game, the bestiary and the wall of shame, and links to the public [ICE City](decks.md#ice-city). It hides what could identify anyone, or help an attacker: the brain cleans the data before sending it, so the full values never reach a visitor's browser. Addresses are cut to their first two parts (`185.12.x.x`); links, the hosts that `wget`, `curl` and `tftp` download from, email addresses and anything shaped like a key (canary keys included) are masked; SSH clients, the boss archive and passwords on the cards stay private.

To show it on your website:

```html
<iframe src="https://ice.example.com/atlas-ice/public/" title="Live honeypot"
        style="width:100%;height:900px;border:0" loading="lazy"></iframe>
```

At most 300 visitors can watch live at the same time.

Every page is sent with a strict Content-Security-Policy: only the page's own scripts run, so text typed by an attacker could not run even if it were ever shown unescaped. Only the public page can be put in an `<iframe>`; the private dashboard cannot. If you change a script in `brain/public/`, rebuild the brain: the policy is computed from the page itself.

![The public page: same look, anonymized data, no settings](../images/public-globe.png)

To preview it before turning it on, open `brain/public/index.html` from this repository in a browser and add `#public` to the address: it shows the public layout with simulated data.

---

[← README](../../README.md) · [The fake shell](fake-shell.md) · **next:** [The decks](decks.md)
