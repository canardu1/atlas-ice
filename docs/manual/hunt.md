# The hunt

Dossiers, botnet families, the Lab and the weekly report.

[← README](../../README.md) · [The decks](decks.md) · **next:** [The game](game.md)

[Attacker dossier](#attacker-dossier) · [Botnet families](#botnet-families) · [Lab](#lab) · [Weekly report](#weekly-report)

## Attacker dossier

Click any card, any line of the live feed or any family member to open its **dossier**: everything that address did, in one page.

- what it is: species, country, first and last seen, time lost in the tarpit;
- its timeline, every event newest first;
- every login it tried and every command it typed, in order — with the recorded output of each command while its session is still in memory;
- the hosts and images it downloads from, and the other members of its family;
- whether it is banned — read live from CrowdSec, with the time left — and whether it was reported;
- when it looks like a person, not a script, and why (interactive SSH client, pauses between commands).

**Ban now** bans the IP through CrowdSec like the automatic bans do, with a duration you pick and the `atlas-ice/manual` scenario, so `cscli decisions list` tells dashboard bans from automatic ones; **Lift the ban** removes the decision. **Report + ban** does both in one click. Every ban and unban asks first, in a confirmation that says what is about to happen: the address, the duration, and whether it also goes to AbuseIPDB. Banning also closes the attacker's open sessions on the spot and asks a root helper (`atlas-ice-kick.path` + `scripts/kick.sh`) to drop its sockets with `ss -K`, since the brain itself is unprivileged.

**Print / save as PDF** gives a clean black-on-white page, and **Copy as text** gives the same in plain text, to attach to an abuse report to its provider or to the police. The dossier is private: the public page never opens it.

![The dossier of one attacker, with its timeline, what it typed, the files it dropped and the URLs it tried](../images/dossier.png)

![The confirmation before a ban: the address, the duration and the AbuseIPDB report](../images/ban-confirm.png)

### Reporting to AbuseIPDB

[AbuseIPDB](https://www.abuseipdb.com) is a shared database of abusive IP addresses, used by firewalls and hosting providers everywhere. Reporting there is the legal way to hit back: the address gets flagged for everyone.

1. Create a free account and an API key at abuseipdb.com.
2. Run `sudo atlas-ice reconfigure` and paste the key when asked. It is kept in `/etc/atlas-ice/secrets.env`.
3. Open a dossier and press **Report to AbuseIPDB**.

Reporting is not banning: a report only tells AbuseIPDB, it does not block the address on your server (that is what **Ban now** does). In the feed, reports get their own green `[Report]` label — and `[Unban]`, `[Error]` have theirs — never mixed up with red `[Ban]` attacks. After every ban the brain checks the decision really exists in CrowdSec: if it does not, an `[Error]` event says so instead of a fake success.

The brain picks the categories from what the attacker did (SSH brute force, hacking, exploited host, web app attack and so on) and writes the comment itself, for example *"Honeypot (ATLAS//ICE): SSH brute force (12 login attempts); 6 commands in a honeypot; tried to install a cryptominer."* The comment never names your server and never quotes what the attacker typed.

To report every banned attacker automatically, answer `true` to the installer's question (`ABUSEIPDB_AUTO=true`). Automatic reports stop at `ABUSEIPDB_DAILY` a day (200 by default; the free plan allows 1,000), and the same address is reported at most once a day.

### IOCs, URLhaus and abuse mailboxes

The brain collects indicators of compromise per attacker: full download URLs, planted SSH keys (as `SHA256:` fingerprints), dropped and launched file paths, and contact emails — all shown in the dossier and included in the copy-as-text report.

- **Download URLs**: found on every trap, also when the command hides them under Base64, Hex, URL encoding or Gzip (marked *decoded*). Each one has a label and the reason for it:
  - *Known malware*: URLhaus lists it.
  - *Suspicious*: the script downloads it and runs it, or it is a file on a bare IP address.
  - *Unclear*: look at it yourself. Not listed does not mean safe.
- **URLhaus**: **Check with URLhaus** asks [abuse.ch](https://urlhaus.abuse.ch) what it knows; **Report selected** sends the URLs you tick, each one once, at most `URLHAUS_DAILY` a day, and asks URLhaus again before it does. Both work only on a click and need `URLHAUS_KEY` (free at auth.abuse.ch, asked by the installer, kept in the secrets file). Your account name is hidden on their public pages. URLhaus accepts only addresses that still serve malware, and may close the account of who keeps sending others: what no attacker used in the last 48 hours cannot be sent. Nothing ever connects to the malware URLs themselves, so that part is your call.
- **Abuse contact**: the brain looks up who owns each attacker's network — RDAP (through rdap.org), with the Abusix DNS zone as a fallback when RDAP names no mailbox — in the background, one query every 4 s at most, cached for 7 days **per network** so one lookup covers every address of the same provider. The dossier's **Report** section shows the provider, its country, whether it is hosting/cloud or a home/mobile access network and its abuse mailbox, and **Prepare report to provider** opens your mail app with a neutral, factual report (UTC times, what the address did, a short excerpt, defanged URLs, nothing about your server): you read it and send it yourself. **Copy the report text** does the same for a web form.
- **Weekly report by provider**: the weekly report adds *Abuse contacts by provider*, the week's attackers grouped by network owner with how many addresses each had and the email to write to: one report per provider instead of one per IP.

## Botnet families

Bots rarely work alone: the same crew hits you from dozens of infected machines. Every 30 seconds the brain links the attackers that share a fingerprint:

- the same **dropper host** in their `wget`/`curl`/`tftp` commands;
- the same **rare password** (passwords everyone tries, like `123456`, don't count);
- the same **opening script**: their first three commands, with numbers and links ignored;
- the same **Docker image** (except plain base images such as `alpine`);
- the same **password it set** (`setpw:`) with `passwd`, `chpasswd` or `usermod -p`, whatever the account: the strongest link there is, because a crew reuses its own password; short or common ones (`123456`, `root123`) don't count;
- the same **SSH key it planted** (`sshkey:`, the `SHA256:` fingerprint `ssh-keygen -lf` prints);
- the same **script marker** (`marker:`), a progress token such as `echo __RP_A__` anywhere on the line; generic ones like `__EOF__` or `__END__` don't count;
- the same **known program** (`tool:`): a bot recognized by its own commands (`brain/tools.go`), whatever address or password it uses. *Telegram & SIM Scout*, for one, looks for logged-in Telegram accounts and modems that receive codes. The dossier names it too.

Planted passwords are shown masked (`Rp-9…`) in the dossier, in its command log and in the text you copy from it, and never go into an AbuseIPDB report.

Linked attackers form a **family** with a generated name, such as *Rusty Hydra*. Each family shows its members as a small graph, the countries it attacks from and the traits that give it away. A new family of three or more triggers a notification. The section is folded by default, with the number of crews (the page shows 12 at most) and their attackers in its title; the page remembers whether you left it open.

![Botnet families: one card per crew, with its members, countries and shared traits](../images/families.png)

## Lab

**Lab** at the top of the dashboard opens `/atlas-ice/lab`, a private page with one job: take the addresses attackers download their malware from, report them, and see whether they go dark.

![The lab: the addresses to report, the one you are looking at with the command it came in, and how long each reported address stayed online](../images/lab.png)

1. **To report.** One row for each address, not for each attacker. The ones [URLhaus](https://urlhaus.abuse.ch) does not know come first. *Left out* holds what needs nothing from you: too old, already offline, already told to the provider, or set aside by you.
2. **Target.** The command with the address marked, why it matters, what URLhaus knows, and who to tell: the three services of the **triple shot**, the hosting provider or, when it looks like a hacked website, its owner. When attackers hid the address under Base64, Hex, URL encoding or Gzip, **Decrypt** takes the layers off one by one.
3. **Takedowns.** What you reported, from the day it was found to the day URLhaus saw it offline. With five reports or more it becomes a chart. After a week still online, it suggests a reminder.
4. **Known attacks.** The attacks you named in earlier versions, still counted when they come back.

**Bounties.** Every address has one, and it adds up in the open:

| What | XP |
|------|----|
| It was caught in your traps | 50 |
| Each further attacker who used it | 5, up to 50 |
| The script runs the file | 20 |
| The address was hidden under encoding | 20 |
| URLhaus did not know it | 30 |

The bounty is locked in when you report the address to one of the three services, or write to its provider. It is paid once, and only when URLhaus sees the address offline after having seen it work since your report. Then the server on the page goes dark, floor by floor: **Flatline**. If it happened while you were away, the lab shows it when you come back. Making up your mind pays 5 XP whether you report an address or set it aside, once for each address: sending more is never worth more.

**Triple shot.** An address can be reported to up to three services, one click each, and each of them protects different people:

| Service | Needs | What it gets |
|---------|-------|--------------|
| [URLhaus](https://urlhaus.abuse.ch) | `URLHAUS_KEY`, free | the address and its threat type, your name hidden |
| [Spamhaus](https://submit.spamhaus.org) | `SPAMHAUS_KEY`, free at auth.spamhaus.org | the server's IP address as an attack, and a short text written by the brain with the full address. It has no category for malware links, so a server with a name cannot go |
| [Netcraft](https://report.netcraft.com) | `NETCRAFT_EMAIL`, your email: it takes no anonymous reports | the address, the same text, and your email, where it answers |

*What goes out* shows the exact text before you press: how many attackers, which days, whether the script runs the file. It quotes nothing they typed and names no machine of yours. A service counts as hit only when it accepted the report. When every service that takes the address knows it the target is **locked on**: there are no points for that, because points for sending would reward sending rubbish. An address URLhaus lists already can still go to the other two while it is online. **Check again** also asks Spamhaus and Netcraft what they made of your report. At most 50 a day go to each.

**Sending.** Right before every report to URLhaus the brain asks it again. If somebody listed the address in the meantime no duplicate goes out, and if URLhaus does not answer nothing is sent. Only addresses an attacker used in the last 48 hours can go: URLhaus takes only what still works, and may close the account of who keeps sending the rest. The same rules hold for the dossier. Mails to providers and owners are only written for you: you read them and send them yourself.

**Automatic check** is off until you turn it on. Then the brain asks URLhaus by itself about new addresses, and once a day about the ones you reported, 30 questions a day at most. It never sends a report.

**What the numbers mean.** Online and offline are what URLhaus says: nothing here ever opens those addresses. *Offline after the report* counts only the addresses you reported that were still seen working afterwards. It is a clue that the report helped, not proof. *Probably a hacked site* is a guess from the folder the file is in.

**Finding the provider** happens only on your click. For an IP address the public registries answer; a name has to be looked up first, and whoever runs it may notice.

The page needs `URLHAUS_KEY` to check addresses and to know when one goes dark. It bans nobody, runs nothing and never appears on the public page. The addresses are kept with the rest of the state in `/var/lib/atlas-ice/state.json`; the attacks collected by earlier versions stay in `/var/lib/atlas-ice/lab.json`.

## Weekly report

Every Monday the brain writes a Markdown report on the week just ended (ISO week, UTC), made to improve the traps rather than to show off:

- **Summary**: connections, unique IPs, time wasted, bans, shell sessions, with the change from the week before.
- **What they were after**: attackers per goal, read from their fake shell commands.
- **Decoys**: hits, unique IPs, depth (hits per IP), bans and time held for each decoy; the ones that went silent.
- **AI shell**: session length, commands per session, the last command typed before leaving (where the fake shell gives itself away) and the most used commands.
- **Credentials tried**: login attempts on the fake SSH and Telnet, with the most tried username and password pairs, usernames and passwords.
- **Looked for, not found**: the paths bots ask the decoys for and no decoy answers: ideas for the next trap.
- **Payloads and downloads**, **Planted SSH keys** (fingerprint, comment, times, IPs, first and last seen), **AI attackers**, **Families**, and everything **new this week**.
- **GeoIP country vs registry country**: addresses GeoIP places in one country whose network is registered (RDAP) in another, e.g. GeoIP France, registered in the Seychelles. The dossier shows the registry country next to GeoIP's when they differ.
- **AI infrastructure discovery**: requests looking for MCP servers and LLM APIs (`/mcp`, `/sse`, `/v1/models`, Ollama's `/api/tags`…), whether a decoy answered them or not, with how many addresses sent them.
- **All commands**: every command typed in the fake shell during the week, most used first.

Reports are kept in `/var/lib/atlas-ice/reports/` (the last 26). Open them from the **Reports** panel of the dashboard, or:

```bash
sudo atlas-ice report        # the last report
sudo atlas-ice report now    # this week so far
```

To fetch them from another machine without the dashboard password, create a read-only token. It opens the reports and nothing else:

```bash
sudo atlas-ice report-token
curl -H "Authorization: Bearer <token>" https://ice.example.com/atlas-ice/api/weekly/latest.md
```

The reports hold attacker IPs and the passwords they tried: keep them private.

---

[← README](../../README.md) · [The decks](decks.md) · **next:** [The game](game.md)
