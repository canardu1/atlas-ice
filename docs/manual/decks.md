# The decks

Charts, a city of attackers, the server under attack, the real systems and the cover.

[← README](../../README.md) · [The main deck](dashboard.md) · **next:** [The hunt](hunt.md)

> **In short:** five extra pages. The one to check now and then is the [Perimeter deck](#perimeter-deck), because it is about your real server. The others are there to look around. New words are explained in [Start here](start-here.md#the-words).

[Signal deck](#signal-deck) · [ICE City](#ice-city) · [Machine deck](#machine-deck) · [Perimeter deck](#perimeter-deck) · [Cover deck](#cover-deck)

## Signal deck

**Signal deck** at the top of the dashboard opens a second page, `/atlas-ice/charts`, that shows the attacks as charts. There is nothing to do on it. Most scales are compressed (logarithmic), so that one busy hour does not flatten everything else: a bar twice as tall is far more than twice the attacks.

![The signal deck: attacks per hour, the weekly heatmap, decoys, stages, countries, species and families as charts](../images/signal-deck.png)

**Signal scope:** attacks per hour over the last 7 days. Red bars under the line are the addresses that got banned.

![Signal scope: an equalizer of attacks per hour, with a burst labelled and the bans hanging below the line](../images/signal-scope.png)

**Kill chain:** where attacks were caught: held in the slow fake login (tarpit), inside a fake service (decoy), or blocked by the firewall (ban).

![Kill chain: packets running along the wires into three glowing gates](../images/signal-kill-chain.gif)

**Temporal grid:** when attacks arrive this week, by day and hour. Brighter means more attacks. The marked square is the current hour, so the hours after it are still empty. **Show as table** gives the same numbers as a table, easier with a screen reader or when you want the exact count; **Hide table** closes it.

![Temporal grid: a heatmap of seven days by twenty-four hours, with a yellow reticle on the current hour](../images/signal-temporal-grid.png)

**Bait matrix:** the twelve fake services attacked the most. Red counts the serious hits: a login, a stolen file, an attempt to run something.

![Bait matrix: a dial with one wedge per decoy](../images/signal-bait-matrix.png)

**Origin vector:** the ten countries most attacks come from, since the first day. It shows where the attacking machines are, not who controls them. *Unknown* means the location lookup (ip-api.com) gave no answer: a DNS filter such as Pi-hole may be blocking it, or a router may be showing its own address instead of the visitor's. These attacks count in the other charts and are only missing from the globe.

![Origin vector: a bar of lamps for each country, with its count and share](../images/signal-origin-vector.png)

**Specimen spectrum:** the kinds of attackers seen so far. The color shows how rare each kind is.

![Specimen spectrum: a column of lamps for each species, coloured by rarity](../images/signal-specimen-spectrum.png)

**Family signal:** groups of addresses that seem to belong to the same attacker, and what they have in common.

![Family signal: one hex per address and the traits each crew shares](../images/signal-family-signal.png)

It refreshes every 15 seconds and wears the color theme you picked on the dashboard. With the public page on, an anonymized version is at `/atlas-ice/public/charts`.

## ICE City

**ICE City** at the top of the dashboard opens `/atlas-ice/city`: a 3D city where every building is an address that hit a trap, and every hit makes it taller. In the middle stands the ATLAS//ICE megabuilding, the one they are all after, with the running count of the hits on its front.

![ICE City: a wireframe skyline of attackers around the ATLAS//ICE tower, one district per country, with lit highways between them, inside the red wall of the Black ICE](../images/ice-city.jpg)

- **Districts are countries.** An address gets its lot the first time it shows up and keeps it, so the city looks the same tomorrow, with more in it.
- **The weather is the traffic.** The brain compares the hits of the last ten minutes with the usual ten minutes of the last day. Far fewer than usual is a clear sky, the usual is steady rain, twice as much is heavy rain, about five times is a storm with lightning. The line under the title and the airship over the city say it in words. During the first hour there is no "usual" yet, so it just rains. Nothing to do about it: a storm means that a lot is being caught.
- **The highways.** A ring road runs between the city and the wall, and four roads on stilts lead past the tower. The more hits, the more cars, as with the rain. The signs over the ring say which country most attackers come from, and which trap they used most. In a replay they follow the day.
- **Music and Sounds.** Two switches at the top (on a phone, under **View**), off until you press them. The music is made in the browser, nothing is downloaded, and it follows the weather: slow at night, hard in a storm. **Sounds** adds the rain, the thunder, each hit as it lands, the bans and the wall.
- **Colors.** **Door** is the trap it came through first: mail, databases, remote shell, web and AI, files, wallets. **Type** is what the bestiary made of it. Click an entry of the legend to light up only those.
- **Lights.** A building is lit while its owner is around, and fades to a dark outline in the days after its last hit.
- **Live.** Each hit flies from the building to the tower, and the building grows. A new address breaks ground in its district.
- **The Black ICE.** A red wall stands around the city. Who gets banned falls to pieces, flies through it and stands outside as a hollow red shape until the ban ends; then the building comes back. Tap one to see since when it is banned. The red dots further out are the addresses the CrowdSec community list keeps away, one dot each, up to 50,000.
- **What the firewall stops.** The wall ripples at the pace of the packets the CrowdSec rules drop. `atlas-ice-sync` reads their counters every 5 minutes and leaves only the total in `/run/atlas-ice-wall/stopped`. The firewall does not say whose packets they were, so the ripples come from anywhere, at most 40 a minute. With a bouncer that does not use iptables this part stays off.
- **Something is looking back.** When a visitor in the fake shell looks like an AI (a clue, not a proof), an eye opens in the wall. If it is still there after 5 minutes, the wall cracks; when it leaves or is banned, the wall closes. Only on the private page: on the public one the visitor would learn it was recognised.
- **The tower.** Tap the tower, or press **Tower**, to see how far attackers got inside the fake company: floor 1 is the first fake server (`office`), 2 is `nas-01`, 3 is `vault-01`, and the floor above is closed. Each floor says how many are there now and how many came in the last 7 days, and lights up while someone is on it. Tap a floor for the list, and a name for its dossier. There is nothing to do here, it is only to look at. Private page only.
- **Replay.** The page opens by growing the city from the first day in 16 seconds. Drag the timeline to any day, or press **Live** to come back to now. A replay grows each building evenly between its first and its last hit, and shows only the bans that hold now. There the weather follows the bars of the timeline: the more newcomers that day, the more it rains.

![The tower panel: how many reached each floor of the fake company, with the visitors of nas-01 listed](../images/ice-city-tower.jpg)

Drag to turn, scroll or pinch to zoom, use two fingers (or Shift) to move. Tap a building for its card, or the tower to fly up to it and see its floors. **Fly to the next tallest** tours the 25 busiest. On the keyboard: arrows, `+`, `-` and Escape. With *reduce motion* turned on there is no replay, no falling rain and no lightning, the highways stand still and nothing flies. On a slow device the page by itself lowers the resolution, then switches off the glow and half of the rain, then the reflections. The signs on the buildings, the cars in the air and in the streets, the steam and the searchlights are only scenery.

Bans and reports are not hits, and neither are the addresses you allowed. The first time it starts, the brain builds the city from the events of the last 90 days; from then on it keeps it in `/var/lib/atlas-ice/city.json`. At 8,000 buildings it pulls down the 400 least worth keeping, small ones not seen for long, and their lots go to the next arrivals.

With the public page on, an anonymized city is at `/atlas-ice/public/city`: the same skyline, with made-up names, times to the minute, the wall with the banned outside it, the same weather, no eye, and no addresses. The browser needs WebGL, and three.js comes from the same CDN as the globe.

## Braindance

**Braindance: play the visits back**, above the fake shell on the dashboard, opens `/atlas-ice/braindance`. It plays a visit to the fake shell as a walk through a room made of light. Each thing a command looks at has its place: the network cards, the logs, the safe with the passwords, the SMS modem. The rest of the room, the rain and the city outside are only scenery. The visitor is a swarm of light: it flies from one to the next with a tail behind it, searches the place with two rings, and turns red around a bait it found. A tidy swarm is the normal case. A loose, restless one marks a visitor that looks human, which is a clue and not a proof. There is nothing to do here, it is only to look at.

![Braindance: the visitor, a swarm of light points, wraps the fake SMS modem in red, next to the fake Telegram folder](../images/braindance.jpg)

- **Commands** shows what was typed, the answer and the ICE comment. **Network** shows what came in and what went out: the command flies in from the door, which carries the visitor's address, and the answer flows back, thicker when it has more lines. A download it asks for is a red thread that breaks on a wall, because the shell is fake and fetches nothing. The line counts and addresses are real. The shape and speed of the streams are only a drawing. **Intent** says in plain words what it was after.
- **Baits found** lists the fake files it noticed, and whether it only saw that they were there or read them. This is worked out from its commands with fixed rules: a good guess, not a proof.
- **The tape.** Drag it to any moment, or use the arrows to go one command at a time. The clock shows the real time. Quick commands last longer on the tape than they really did, so you can read them, and long pauses are shortened.
- **Music and Sounds.** Two switches at the top, off until you turn them on, and remembered in your browser. The browser makes both by itself: nothing is downloaded. The music changes a little with the layer and goes quiet when the tape stops. The sounds follow the visit: keys for a command, a low hit for a bait, a crash for a blocked download.
- **Which visits.** The last 20 different ones with at least two commands, or that found a bait. When bots repeat the same commands, only the newest visit is kept, with a count. The first 80 commands of a visit are kept.
- **Older visits.** For the last visit and the human ones from before this page existed, the time of each command is estimated, and the page says so.

Private page only: it shows which files are bait. With *reduce motion* turned on it starts paused and nothing floats.

## Machine deck

**Machine deck** at the top of the dashboard opens `/atlas-ice/machine`: how the server itself is doing, in the same style and updated every 5 seconds.

![The machine deck: load against attacks, CPU cores, memory, network, disk and the state of each service](../images/machine-deck.png)

- **Load vs attacks:** CPU use at the top and attacks at the bottom, for each hour of the last 7 days. If the CPU rises every time the attacks do, the attacks are slowing your server down.
- **Core reactor:** how busy each CPU core is right now. Short bursts are normal.
- **Memory banks:** memory in use, file cache and swap. The file cache is given back when a program needs it.
- **Net flux:** traffic in and out over the last 5 minutes, with the totals of the last 24 hours.
- **Storage platter:** the disk that holds the ATLAS//ICE data and, after two days of readings, when it would fill up at the current pace.
- **Trap vitals:** one tile per ATLAS//ICE service: online or down, memory against its limit, CPU, uptime and restarts.

If the line at the top is green, there is nothing to do. It turns amber or red when something needs attention, and says what: a service that is down or keeps restarting, a service close to its memory limit, or disk, memory or CPU over 85% (red from 95%).

It is private, with no public version: the load of the server would tell an attacker how well the attack is going. Other software on the server counts in the totals but is never named. The brain reads everything from `/proc`, the cgroups and the file system inside its usual sandbox, and keeps 7 days in `/var/lib/atlas-ice/machine.json`. The service tiles need cgroup v2, the default on current distributions. The page lives on the server it watches, so it cannot warn you when the whole server is down: use an outside check for that.

## Perimeter deck

The other pages are about the fake services. **Perimeter deck**, at `/atlas-ice/perimeter`, is about your real server: who logged in, what was blocked and what changed. If the line at the top is green, there is nothing to do. It is updated every minute.

![The perimeter deck: logins on the real SSH, attacks blocked per service, attackers seen on both sides, antivirus, updates and certificates, and changes to the system](../images/perimeter-deck.png)

- **Real door:** logins on your real SSH over the last 7 days. Green bars going up are logins that worked, red bars going down are attempts that were refused; many refused attempts are normal. Check the first list below the chart: every login should be yours. A key never seen before, or a first login with a password, is red. A known key from a new network is amber.
- **Turned away:** who tried to log in on your real SSH and was refused, with the owner of the network, the number of attempts and whether it had been in the traps before. Research scanners, which map the whole internet, are named. Click an address to open its dossier: it shows what it did on your real server and in the traps, in order of time. If somebody was in the fake shell and then tried the real SSH, or came back to it, it goes to the top of the list and the line at the top of the page turns amber for a day. Somebody who only looked at the port, without trying to log in, is not listed.
- **Shield wall:** attacks on your real services that fail2ban, CrowdSec and ModSecurity blocked. Many blocks mean your protection is working. Act if one of the tools is shown as stopped. Bans made by the traps are not counted.
- **Crossover:** attackers who touched both a trap and a real service, and which came first. It looks in the whole event log, 90 days. Click an address to open its dossier. For information only.
- **Antivirus:** last full scan, infected files and age of the signatures (ImunifyAV; for ClamAV only the signatures, as it keeps no record of scans). A scan you planned yourself in root's crontab is read too: the deck shows *every Monday* and warns when that day's scan did not run within twelve hours. Files in ImunifyAV's ignore list raise no alarm, but are still counted apart.
- **Patch level:** updates waiting, whether the server needs a restart, and the days left on each certificate used by nginx or Apache. Certificates usually renew by themselves: look into one that gets under 7 days.
- **Tripwire:** changes to the things an intruder would touch to get back in: SSH keys, administrators, login accounts, open ports, scheduled jobs, system services and SSH settings. If you made the change, confirm it as shown below. If you did not, look into it now.

When it starts it takes the current state, and the logins of the last 7 days, as known: read that list once and check that it is all yours. After a change you made yourself, clear the alarm on the server:

```bash
sudo atlas-ice perimeter      # details, with the names the page leaves out
sudo atlas-ice perimeter ok   # it was me
```

The brain, which faces the internet, gets no new permissions. A separate helper (`scripts/perimeter.py`) runs as root once a minute in a sandbox that cannot write to the system or reach anything but localhost, and leaves a summary in `/var/lib/atlas-ice-perimeter`. The brain can read it but not change it: someone who broke into the dashboard could not silence an alarm. It never bans or changes anything, and hosted sites appear only as counts. The page is private, with no public version. Set `PERIMETER=false` to turn it off.

It helps you notice early; it is not a guarantee. An intruder who becomes root can fool any monitor that runs on the same server.

## Cover deck

The fake shell only works while attackers believe it is a real server. **Cover deck**, at `/atlas-ice/cover`, compares what they typed with what it answered, and looks for answers that could give it away. If the line at the top says *Cover holds*, there is nothing to do.

![The cover deck: a spectrogram of the commands typed second by second, the cracks found, how attackers test the shell, visits cut short, what they did not find and which programs came back](../images/cover-deck.png)

- **Polygraph:** what attackers type after getting in, and when, over the last two weeks. Time runs from left to right, starting at the first command. Each row is a command, and it gets brighter where more visits typed it at that moment. A red × is a wrong answer from the fake shell. Pick a program to see it alone, or press **Listen** to hear it. A thin strip below counts visits and wrong answers per day.
- **Cracks:** wrong answers, which a real Linux would never give, such as a missing `/proc/meminfo`, an `ls -la` that prints nothing, a remark like "(no output)", or an archive typed in the command that `gzip` does not unpack. *Open*: it still happens; update ATLAS//ICE, and if it stays open, please report it on GitHub. *Waiting*: nobody has asked again since the last update. *Mended*: asked again, and answered well.
- **Interrogation:** the checks attackers run to find out if the server is fake (honeypot names, many checks at once, virtual machine checks, a random password after getting in), and whether they stayed afterwards. If most of them leave after the same check, that check probably exposes the shell.
- **Walkouts:** visits that ended much earlier than usual for the same program. The attacker may have noticed something, or the connection just dropped.
- **Wish list:** files and programs they asked for and did not find, and the web pages no trap answers. Pages the AI answers are marked and come after the unanswered ones. Ideas for future traps, not problems. Entries marked "leave it" are right to be missing and come last.
- **Comebacks:** attack programs that came back from other addresses. A good sign: they still think the server is real.

**Copy briefing** puts the same findings on one page of text, for the AI assistant or the person who improves the traps: open cracks with the exact line they were typed in, whether the last update held, where visits end early, what was asked for and missing, and programs never seen before. It goes nowhere by itself. The commands in it were written by attackers, possibly for an AI to read, so they are quoted and marked as data, and text that looks like orders to an AI is left out. That filter cannot catch everything: read what you paste, and let the assistant propose, not act. IP addresses and links are left out and passwords masked.

The line at the top changes only when a wrong answer is found. The rules are fixed (`brain/cover.go`), with no AI, so a new kind of mistake shows only once someone writes a rule for it. The page is private, with no public version: it would tell attackers what to check. It starts from the logs still on disk and keeps 90 days in `/var/lib/atlas-ice/cover.json`, attacker addresses included; the commands behind the spectrogram, with passwords masked, only 15 days.

---

[← README](../../README.md) · [The main deck](dashboard.md) · **next:** [The hunt](hunt.md)
