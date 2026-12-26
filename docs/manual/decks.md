# The decks

Charts, the server under attack, the real systems and the cover.

[← README](../../README.md) · [The main deck](dashboard.md) · **next:** [The hunt](hunt.md)

[Signal deck](#signal-deck) · [Machine deck](#machine-deck) · [Perimeter deck](#perimeter-deck) · [Cover deck](#cover-deck)

## Signal deck

**Signal deck** at the top of the dashboard opens a second page, `/atlas-ice/charts`, that shows the same data as charts:

![The signal deck: attacks per hour, the weekly heatmap, decoys, stages, countries, species and families as charts](../images/signal-deck.png)

**Signal scope:** attacks per hour over the last 7 days as an equalizer, on a log scale so one burst does not hide the rest of the week. Bans hang below the line.

![Signal scope: an equalizer of attacks per hour, with a burst labelled and the bans hanging below the line](../images/signal-scope.png)

**Kill chain:** how many events each gate caught (tarpit, decoy, ban), with real events of the week running into them.

![Kill chain: packets running along the wires into three glowing gates](../images/signal-kill-chain.gif)

**Temporal grid:** the current week by day and hour, Monday to Sunday, to see when bots are busiest. A reticle marks the current hour; the hours after it stay empty.

![Temporal grid: a heatmap of seven days by twenty-four hours, with a yellow reticle on the current hour](../images/signal-temporal-grid.png)

**Bait matrix:** the twelve decoys with the most hits, on a log scale, with the hits that mattered in red.

![Bait matrix: a dial with one wedge per decoy](../images/signal-bait-matrix.png)

**Origin vector:** the ten countries that attack the most, all time, and their share.

![Origin vector: a bar of lamps for each country, with its count and share](../images/signal-origin-vector.png)

**Specimen spectrum:** the species caught, on a log scale, coloured by rarity.

![Specimen spectrum: a column of lamps for each species, coloured by rarity](../images/signal-specimen-spectrum.png)

**Family signal:** the size of each botnet family and what ties its members together.

![Family signal: one hex per address and the traits each crew shares](../images/signal-family-signal.png)

It refreshes every 15 seconds and wears the color theme you picked on the dashboard. With the public page on, an anonymized version is at `/atlas-ice/public/charts`.

## Machine deck

**Machine deck** at the top of the dashboard opens a third page, `/atlas-ice/machine`: how the server itself is doing, in the same style and updated every 5 seconds.

![The machine deck: load against attacks, CPU cores, memory, network, disk and the state of each service](../images/machine-deck.png)

- **Load vs attacks:** CPU above the line and attacks below, hour by hour for 7 days, with what the busiest hour cost.
- **Core reactor:** the load of each CPU core, live.
- **Memory banks:** RAM in use, file cache and swap.
- **Net flux:** traffic in and out over the last 5 minutes, with the totals of the last 24 hours.
- **Storage platter:** the disk that holds the ATLAS//ICE data and, after two days of readings, when it would fill up at the current pace.
- **Trap vitals:** one tile per ATLAS//ICE service: online or down, memory against its limit, CPU, uptime and restarts.

The line at the top turns amber or red when something needs attention: a service that is down or keeps restarting, a service close to its memory limit, or disk, memory or CPU over 85% (red from 95%).

It is private, with no public version: the load of the server would tell an attacker how well the attack is going. Other software on the server counts in the totals but is never named. The brain reads everything from `/proc`, the cgroups and the file system inside its usual sandbox, and keeps 7 days in `/var/lib/atlas-ice/machine.json`. The service tiles need cgroup v2, the default on current distributions. The page lives on the server it watches, so it cannot warn you when the whole server is down: use an outside check for that.

## Perimeter deck

The traps show who attacks. **Perimeter deck**, at `/atlas-ice/perimeter`, is about the real systems behind them: what got through, more than what was tried. It is updated every minute.

![The perimeter deck: logins on the real SSH, attacks blocked per service, attackers seen on both sides, antivirus, updates and certificates, and changes to the system](../images/perimeter-deck.png)

- **Real door:** logins and failed attempts on your real SSH, hour by hour for 7 days, and who logged in. A key never seen before, or a first login with a password, is red. A known key from a new network is amber.
- **Shield wall:** what fail2ban, CrowdSec and ModSecurity blocked on SSH, websites, mail and the server panel. Bans made by the traps are not counted, and a missing or stopped tool is named.
- **Crossover:** which attackers touched both a trap and a real service, and which came first.
- **Antivirus:** last full scan, infected files and age of the signatures (ImunifyAV; for ClamAV only the signatures, as it keeps no record of scans). A scan you planned yourself in root's crontab is read too: the deck shows *every Monday* and warns when that day's scan did not run within twelve hours. Files in ImunifyAV's ignore list raise no alarm, but are still counted apart.
- **Patch level:** updates waiting, restart pending, and the days left on each certificate used by nginx or Apache.
- **Tripwire:** changes to SSH keys, administrators, login accounts, open ports, scheduled jobs, system services and SSH settings.

When it starts it takes the current state, and the logins of the last 7 days, as known: read that list once and check that it is all yours. After a change you made yourself, clear the alarm on the server:

```bash
sudo atlas-ice perimeter      # details, with the names the page leaves out
sudo atlas-ice perimeter ok   # it was me
```

The brain, which faces the internet, gets no new permissions. A separate helper (`scripts/perimeter.py`) runs as root once a minute in a sandbox that cannot write to the system or reach anything but localhost, and leaves a summary in `/var/lib/atlas-ice-perimeter`. The brain can read it but not change it: someone who broke into the dashboard could not silence an alarm. It never bans or changes anything, and hosted sites appear only as counts. The page is private, with no public version. Set `PERIMETER=false` to turn it off.

It helps you notice early; it is not a guarantee. An intruder who becomes root can fool any monitor that runs on the same server.

## Cover deck

A trap works while they believe it. **Cover deck**, at `/atlas-ice/cover`, reads what attackers typed in the fake SSH shell and what it answered, and shows where the disguise is thin.

![The cover deck: a spectrogram of the commands typed second by second, the cracks found, how attackers test the shell, visits cut short, what they did not find and which programs came back](../images/cover-deck.png)

- **Polygraph:** a spectrogram of the last two weeks. All visits start together at the first command; each line is a command, brighter the more often it was typed at that second, with a red × where our answer was wrong. Pick a program to see its print alone, or press **Listen** to hear it. A thin strip below counts visits and wrong answers per day.
- **Cracks:** answers a real Linux would never give, such as a missing `/proc/meminfo`, an `ls -la` that prints nothing, a remark like "(no output)", or an archive typed in the command that `gzip` does not unpack. *Open*: it still happens. *Waiting*: nobody has asked again since the last update. *Mended*: asked again, and answered well.
- **Interrogation:** how they test the shell (honeypot names, batteries of checks, virtual machine checks, a random password after getting in) and whether they carry on afterwards.
- **Walkouts:** each visit against the usual length of the same program. A short one is a clue, not proof: the line may just have dropped.
- **Wish list:** files and programs they asked for and did not find, and the web paths no trap answers.
- **Comebacks:** programs that return from other addresses, day by day.

**Copy briefing** puts the same findings on one page of text, for the AI assistant or the person who improves the traps: open cracks with the exact line they were typed in, whether the last update held, where visits end early, what was asked for and missing, and programs never seen before. It goes nowhere by itself. The commands in it were written by attackers, possibly for an AI to read, so they are quoted and marked as data, and text that looks like orders to an AI is left out. That filter cannot catch everything: read what you paste, and let the assistant propose, not act. IP addresses and links are left out and passwords masked.

Only a crack changes the line at the top. The rules are fixed (`brain/cover.go`), with no AI, so a new kind of mistake shows only once someone writes a rule for it. The page is private, with no public version: it would tell attackers what to check. It starts from the logs still on disk and keeps 90 days in `/var/lib/atlas-ice/cover.json`, attacker addresses included; the commands behind the spectrogram, with passwords masked, only 15 days.

---

[← README](../../README.md) · [The main deck](dashboard.md) · **next:** [The hunt](hunt.md)
