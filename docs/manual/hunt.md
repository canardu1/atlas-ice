# The hunt

Dossiers, botnet families, the Lab and the weekly report.

[← README](../../README.md) · [The decks](decks.md) · **next:** [The game](game.md)

> **In short:** what you can find out about an attacker, and how to report one if you want to. All of it is optional: bans happen by themselves.

[Attacker dossier](#attacker-dossier) · [Botnet families](#botnet-families) · [Lab](#lab) · [Weekly report](#weekly-report)

## Attacker dossier

Click any card, any line of the live feed or any family member to open its **dossier**: everything that address did, in one page.

- what it is: species, country, first and last seen, time lost in the tarpit;
- its timeline, every event newest first;
- every login it tried and every command it typed, in order — with the recorded output of each command while its session is still in memory;
- the hosts and images it downloads from, and the other members of its family;
- when the fake shell let it in, with which user and password, and whether it then typed anything. If another address later tries the same pair, both dossiers say so: a clue, not proof, because many bots try the same lists. Logins from before this was recorded are left out;
- the bait passwords it found, and whether they came back ([how it works](traps.md#passwords-that-come-back));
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

The **AbuseIPDB page** link next to the address, at the top of the dossier, shows what is already known about it. It is there for every address, also one that never touched a trap. It is only a link: you need no key, nothing is reported, and it does not tell AbuseIPDB which dashboard you came from. The public page does not have it, because it shows no address.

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
- **Abuse contact**: the brain looks up who owns each attacker's network — RDAP (through rdap.org), with the Abusix DNS zone as a fallback when RDAP names no mailbox — in the background, one query every 4 s at most, cached for 7 days **per network** so one lookup covers every address of the same provider. An answer wider than a /8 (or a /16 of IPv6) is refused: that is a registry saying it does not know, not an owner. The dossier's **Report** section shows the provider, its country, whether it is hosting/cloud or a home/mobile access network and its abuse mailbox, and **Prepare report to provider** opens your mail app with a neutral, factual report (UTC times, what the address did, a short excerpt, defanged URLs, nothing about your server): you read it and send it yourself. **Copy the report text** does the same for a web form.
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

**Lab** at the top of the dashboard opens `/atlas-ice/lab`, a private page with one job: take the addresses attackers download their malware from, report them, and see whether they go offline.

![The lab: the three groups, the address you are looking at with the command it came in, and how long each reported address stayed online](../images/lab.png)

Every address is in one of three groups, and the numbers at the top are the lengths of their lists. Press one to see its list.

1. **To decide.** Attackers used these lately, and nobody took care of them. Report them or set them aside. The ones [URLhaus](https://urlhaus.abuse.ch) does not know come first.
2. **Waiting for an answer.** You reported these, and URLhaus has not seen them go offline yet. You can tell another service too, or just wait. *Used again by attackers* means that URLhaus had seen the address offline and an attacker used it again since: the next check says whether it is back.
3. **Closed.** Nothing left to do: offline, too old, already told to the provider by somebody else, set aside, or archived by you. An old address comes back by itself when attackers use it again.

Addresses on the same server stay together in the list.

**This address** shows the command with the address marked, why it matters, what URLhaus knows, and who to tell: three services, the hosting provider or, when it looks like a hacked website, its owner. When attackers hid the address under Base64, Hex, URL encoding or Gzip, **Decrypt** takes the layers off one by one. When the name belongs to a known company (file storage, a rented server, a tunnel, a free name) the lab says which one.

**Your reports** is the history of what you reported, from the day each address was found to the day URLhaus saw it offline. With five reports or more it becomes a chart. After a week still online, it suggests a reminder to the provider. **Archive here** takes away a report that was wrong or leads nowhere: it moves to *Closed*, it is no longer checked by itself, it can no longer earn points, and the XP you already earned stays. It changes only your list. Nothing is withdrawn from URLhaus, Spamhaus or Netcraft: for that, write to them. **Follow it again** brings it back.

An address is not offered at all when the script only reads words from it, or when its line is switched off: the attacker's dossier still shows it, and says why. If URLhaus lists it, it comes back. Scripts often leave a hole in the address, such as `/bins/$A`, and fill it with the kind of processor: the lab reads the values from the script, without running it, and gives you every complete address. When the script works the value out by itself, the address stays incomplete: the dossier shows it, and nobody can report it.

**Bounties.** Every address has one, and it adds up in the open:

| What | XP |
|------|----|
| Your traps found it | 50 |
| Each further attacker who used it | 5, up to 50 |
| The script runs the file | 20 |
| The address was hidden under encoding | 20 |
| URLhaus did not know it | 30 |

The points are set when you report the address to one of the three services, or write to its provider. You earn them once, and only when URLhaus sees the address offline after having seen it online since your report. Then the server on the page switches off, floor by floor. If it happened while you were away, the lab shows it when you come back.

A server that goes offline right after your report may pay nothing: if nobody saw it online after the report, there is no proof that the report did it. With the automatic check on, the lab asks URLhaus early, so this happens less.

Making up your mind pays 5 XP whether you report an address or set it aside, once for each address: sending more is never worth more.

**Three services.** An address can be reported to up to three services, one click each, and each of them protects different people:

| Service | Needs | What it gets |
|---------|-------|--------------|
| [URLhaus](https://urlhaus.abuse.ch) | `URLHAUS_KEY`, free | the address and its threat type, your name hidden |
| [Spamhaus](https://submit.spamhaus.org) | `SPAMHAUS_KEY`, free at auth.spamhaus.org | the server's IP address as an attack, and a short text written by the brain with the full address. It has no category for malware links, so a server with a name cannot go |
| [Netcraft](https://report.netcraft.com) | `NETCRAFT_EMAIL`, your email: it takes no anonymous reports | the address, the same text, and your email, where it answers |

*What goes out* shows the exact text before you press: how many attackers, which days, whether the script runs the file. It quotes nothing they typed and names no machine of yours. An address URLhaus lists already can still go to the other two while it is online, unless its provider was told already. When every service that takes the address knows it, the page says **All told**: there are no points for that, because points for sending would reward sending rubbish.

Sending is not the same as being believed, so each service shows its real answer:

| Answer | What it means |
|--------|---------------|
| **Sent** | It has the report. No answer yet |
| **Accepted** | URLhaus or Spamhaus lists it now, or Netcraft found it malicious |
| **Found nothing** | It looked and saw no threat, so it blocks nothing |
| **Knew it** | Somebody had told it before you |

**Check again** also asks Spamhaus and Netcraft for their answer. At most 50 a day go to each.

**Sending.** Right before every report to URLhaus the brain asks it again. If somebody listed the address in the meantime no duplicate goes out, and if URLhaus does not answer nothing is sent. Only addresses an attacker used in the last 48 hours can go: URLhaus takes only what still works, and may close the account of who keeps sending the rest. The same rules hold for the dossier. Mails to providers and owners are only written for you: you read them and send them yourself.

**Automatic check** is off until you turn it on. Then the brain asks URLhaus by itself, 30 questions a day at most:

- about new addresses;
- about each report: one hour after it, then every 6 hours for three days, then once a day until it is offline;
- about an address that was offline, or left to its provider, when attackers use it again. One left to its provider is also asked once a week.

It never sends a report.

**What the numbers mean.** Online and offline are what URLhaus says: nothing here ever opens those addresses. *Offline after your report* counts only the addresses you reported that were still seen working afterwards. It is a clue that the report helped, not proof. *Probably a hacked website* is a guess from the folder the file is in.

**Finding the provider** happens only on your click. For an IP address the public registries answer; a name has to be looked up first, and whoever runs it may notice.

The page needs `URLHAUS_KEY` to check addresses and to know when one goes offline. It bans nobody, runs nothing and never appears on the public page. The addresses are kept with the rest of the state in `/var/lib/atlas-ice/state.json`; the attacks collected by earlier versions stay in `/var/lib/atlas-ice/lab.json`.

## Weekly report

Every Monday the brain writes a Markdown report on the week just ended (ISO week, UTC), made to improve the traps rather than to show off:

- **Summary**: connections, unique IPs, time wasted, bans, shell sessions, with the change from the week before.
- **What they were after**: attackers per goal, read from their fake shell commands.
- **Decoys**: hits, unique IPs, depth (hits per IP), bans and time held for each decoy; the ones that went silent.
- **AI shell**: session length, commands per session, the last command typed before leaving (where the fake shell gives itself away) and the most used commands.
- **Credentials tried**: login attempts on the fake SSH and Telnet, with the most tried username and password pairs, usernames and passwords.
- **Looked for, not found**: the paths bots ask the decoys for and no decoy answers: ideas for the next trap.
- **Answered by the AI**: the paths with no decoy of their own, where the AI wrote the page.
- **Answered all the same**: the paths with no bait that a fixed page or the tarpit answered.
- **Payloads and downloads**, **Planted SSH keys** (fingerprint, comment, times, IPs, first and last seen), **AI attackers**, **Families**, and everything **new this week**.
- **GeoIP country vs registry country**: addresses GeoIP places in one country whose network is registered (RDAP) in another, e.g. GeoIP France, registered in the Seychelles. The dossier shows the registry country next to GeoIP's when they differ.
- **AI infrastructure discovery**: requests looking for MCP servers and LLM APIs (`/mcp`, `/sse`, `/v1/models`, Ollama's `/api/tags`…), whether a decoy answered them or not, with how many addresses sent them.
- **All commands**: every command typed in the fake shell during the week, most used first.

Reports are kept in `/var/lib/atlas-ice/reports/` (the last 26). Read them in the **Weekly reports** panel of the dashboard, laid out with tables; **Download .md** gives you the original file. Or from the server:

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
