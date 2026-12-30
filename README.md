<div align="center">

<img src="docs/images/readme/hero.svg" width="100%" alt="ATLAS//ICE: bot traps for Ubuntu servers">

**An SSH tarpit, a fake server run by an AI and twenty decoys, on your real Ubuntu box.**<br>
Bots break into the wrong machine, lose their time, leave their tools behind and get banned on every port.

[![Release](https://img.shields.io/github/v/release/canardu1/atlas-ice?style=for-the-badge&label=release&labelColor=05050b&color=0cf0ff)](https://github.com/canardu1/atlas-ice/releases/latest)
[![Ubuntu](https://img.shields.io/badge/ubuntu-22.04_%7C_24.04-ff2a5c?style=for-the-badge&labelColor=05050b)](docs/manual/install.md#requirements)
[![Plesk](https://img.shields.io/badge/plesk-optional-ff4fc3?style=for-the-badge&labelColor=05050b)](docs/manual/install.md)
[![Docker](https://img.shields.io/badge/docker-not_needed-f7ff2a?style=for-the-badge&labelColor=05050b)](docs/manual/install.md#what-the-installer-does)
[![License](https://img.shields.io/badge/license-MIT-2dff7a?style=for-the-badge&labelColor=05050b)](LICENSE)

**[Traps](#the-traps)** · **[How it works](#how-it-works)** · **[Decks](#the-decks)** · **[Hunt](#the-hunt)** · **[Game](#the-game)** · **[Install](#install)** · **[Home Assistant](#home-assistant)** · **[Rules](#house-rules)** · **[Manual](#the-manual)**

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/canardu1/atlas-ice/main/install.sh | sudo bash
```

One command, no Docker, updates itself from the GitHub releases.

**In plain English:** it puts fake services next to your real ones. Only attackers use them. They lose time there, you see what they do, and whoever goes far enough is blocked. New to this? **[Start here](docs/manual/start-here.md)**.

## Home Assistant

**[ATLAS//ICE//BRIDGE](https://github.com/Ben1991/atlas-ice-bridge)** by [Ben1991](https://github.com/Ben1991) brings your ATLAS//ICE counters into Home Assistant: open tarpit connections, bans, decoy hits and more. It runs next to ATLAS//ICE, uses the [read-only token](docs/manual/api.md#read-only-token) (v1.50.0 or later) and never forwards attacker addresses or commands.

It is a separate community project, so please report Bridge problems in its own repository. Setting a Bridge password is optional but recommended.

<br>

![The ATLAS//ICE dashboard: a 3D globe with incoming attacks and the live counters, next to the fake shell replaying the last session](docs/images/dashboard-globe.png)

<div align="center"><sub>The main deck in demo mode, with simulated traffic.</sub></div>

<br>

<img src="docs/images/readme/session.svg" width="100%" alt="A made-up visit: a bot logs in with 123456, looks at the GPUs, takes a canary AWS key, tries to download malware and is banned on every port">

<div align="center"><sub>A made-up session. The real ones are worse.</sub></div>

<br>

<img src="docs/images/readme/bar-traps.svg" width="100%" alt="">

## The traps

<!-- The faces are the ones the dashboard draws on its tiles. -->

```text
   >_____      ||||      ____      _/\
   |>_ AI|    [o o o]   (____)    |XMR|
   |_____|    [_____]   (____)     \/
   AI SHELL   ROUTER   DATABASES  WALLETS

    ## .       .---.     [GPU]     .env
   ##### =     |[o]|    |~~~~~|   [*key*]
   \___/       |___|>    0.5w/s     ``
   DOCKER     ANDROID   FREE GPU  BAIT KEYS
```

| | What bots find | What they really get |
|---|---|---|
| **Tarpit** | An SSH port that is about to answer | A greeting that never ends, and slower at every visit |
| **AI shell** | A root shell on a 64-thread server with two idle A100s | An LLM playing Ubuntu, files that stay where they put them, and [two more fake servers](docs/manual/dashboard.md#the-dashboard), each one `ssh` further in |
| **Databases and nodes** | Elasticsearch, Redis, Docker, WebLogic, Pulsar, Bitcoin and Ethereum with the door open | Made-up records, wallets that never pay, containers that never start |
| **Bait files** | `.env`, `.git/config`, AWS and AI keys | Keys that open nothing. Add a canary token and they [tell you who used them](docs/manual/traps.md#canary-keys) |
| **Old iron** | A home router, an Android device, mail and FTP | Logins that go nowhere, all written down |
| **Traps for AI agents** | A free GPU, an MCP server, notes "for automated agents" | One word every two seconds, and [an endless chain of tasks that burns their tokens](docs/manual/traps.md#traps-for-ai-attackers) |

Every trap describes the same machine, so nothing contradicts anything. **[All the decoys, port by port →](docs/manual/traps.md)**

<br>

<img src="docs/images/readme/bar-path.svg" width="100%" alt="">

## How it works

```text
         ░▒▓█  T H E   N E T  █▓▒░
                     │
      ┌──────────────┼──────────────┐
      │ :2222        │ :2223        │ :9200 …
      ▼              ▼              ▼
╔════════════╗╔════════════╗╔════════════╗
║   TARPIT   ║║  AI SHELL  ║║   DECOYS   ║
║            ║║            ║║            ║
║  please    ║║  welcome,  ║║  help      ║
║  hold.     ║║  root      ║║  yourself  ║
╚═════╤══════╝╚══════╤═════╝╚═══════╤════╝
      └──────────────┼──────────────┘
                     ▼
               ╔═══════════╗
               ║ THE BRAIN ║──► globe, decks,
               ╚═════╤═════╝    dossiers, XP
                     │ ban
                     ▼
               ┌───────────┐
               │ CrowdSec  │──► every port
               └───────────┘    goes dark
```

1. **They wait.** The tarpit holds a bot for minutes or hours. Every minute spent here is not spent on somebody else.
2. **They get in.** A weak password "works". They type, steal, download and brag, and all of it is recorded. Nothing they run ever runs.
3. **They go dark.** After a few commands, or when they leave, CrowdSec bans the address on every port of the server.

It never attacks back: most attackers are infected machines that belong to somebody.

<br>

<img src="docs/images/readme/bar-decks.svg" width="100%" alt="">

## The decks

A live console in your browser, private and behind a password.

| Deck | The question it answers |
|------|-------------------------|
| **[Main](docs/manual/dashboard.md)** | Who is attacking now, and what are they typing? |
| **[Signal](docs/manual/decks.md#signal-deck)** | When, from where, on which traps? |
| **[ICE City](docs/manual/decks.md#ice-city)** | What does everyone who ever attacked look like, as a skyline? |
| **[Braindance](docs/manual/decks.md#braindance)** | What did a visitor do in the fake shell, step by step, and what was it after? |
| **[Machine](docs/manual/decks.md#machine-deck)** | How is the server doing while it takes the hits? |
| **[Perimeter](docs/manual/decks.md#perimeter-deck)** | Are the **real** systems safe: SSH, firewall, antivirus, updates, certificates? |
| **[Cover](docs/manual/decks.md#cover-deck)** | Do they still believe the fake server, and what gives it away? |
| **[Lab](docs/manual/hunt.md#lab)** | Which malware servers do I report, and did they go down? |
| **[Icebreaker](docs/manual/icebreaker.md)** | Which of my own traps would a careful attacker see through? |

<table>
<tr>
<td width="50%"><a href="docs/manual/decks.md#signal-deck"><img src="docs/images/signal-kill-chain.gif" alt="Signal deck: how far the attackers get, step by step"></a></td>
<td width="50%"><a href="docs/manual/dashboard.md#time-lapse"><img src="docs/images/timelapse-globe.gif" alt="A week of attacks replayed on the globe"></a></td>
</tr>
<tr>
<td align="center"><sub><b>SIGNAL</b> · how deep they go</sub></td>
<td align="center"><sub><b>TIME-LAPSE</b> · a week of attacks in 30 seconds</sub></td>
</tr>
</table>

Want to show it off? The [public page](docs/manual/dashboard.md#public-showcase) is an anonymized copy for your website. It is off until you turn it on.

<br>

<img src="docs/images/readme/bar-hunt.svg" width="100%" alt="">

## The hunt

```text
  BOT GETS IN
       └─► DOWNLOADS MALWARE
                └─► YOU GET THE ADDRESS
                             │
       ┌──────────────┬──────┴───────┐
       ▼              ▼              ▼
  1. URLHAUS    2. SPAMHAUS    3. NETCRAFT
       └──────────────┼──────────────┘
                      ▼
               ► LOCKED ON ◄

  __/\____/\____/\_________________________
             server offline
             F L A T L I N E   +150 XP
```

- **[The Lab](docs/manual/hunt.md#lab)** puts a bounty on every address that spreads malware. Report it to up to three services, one click each. When the server goes offline, you collect.
- **[Stolen keys](docs/manual/traps.md#canary-keys)** shows who took a canary key, how long after it was used, and from where.
- **[Bait passwords](docs/manual/traps.md#passwords-that-come-back)** are different for every visitor. When one is used on another trap, you see who took it and who came back with it.
- **[Dossiers](docs/manual/hunt.md#attacker-dossier)** keep everything one attacker did: logins, commands, files, goals.
- **[Botnet families](docs/manual/hunt.md#botnet-families)** link the attackers that share a password, a key or a script.

The Lab sends nothing without your click, and never opens those addresses itself. Reports to AbuseIPDB can be automatic, if you want. CrowdSec shares what it bans with its community.

![The lab: the addresses to report, the one you are looking at with the command it came in, and how long each reported address stayed online](docs/images/lab.png)

<br>

<img src="docs/images/readme/bar-game.svg" width="100%" alt="">

## The game

```text
   (o_O)     [=_=]    _____     /\_/\
  /|_ _|\   -|[#]|-  |PAY $|   (o . o)
    / \      _| |_   |_____|    >~~~<
   HUMAN     ROGUE   RANSOMER   MAZE
  OPERATOR   AGENT             CRAWLER

   (-_-)      _/\     o-o-o      ___
   Zz z      |XMR|    |\|/|     |[.]|
  _|__|_      \/      o-o-o     |_k_|
  TARPIT     CRYPTO   BOTNET     DOOR
  SLEEPER    MINER   RECRUITER  KNOCKER
```

Every attacker becomes a card with a name, like *Hungry Crypto Miner #412*. There are **23 species** to find, **60 achievements**, **30 levels** from *Script Kiddie Hunter* to *Zero-Day Oracle*, weekly challenges, and a wall of shame for the worst passwords and ransom notes.

And sometimes the thing typing is not a script:

```text
                .----.
               / x  x \
              |   /\   |
               \ |==| /
                `----`
██████╗  ██████╗ ███████╗███████╗
██╔══██╗██╔═══██╗██╔════╝██╔════╝
██████╔╝██║   ██║███████╗███████╗
██╔══██╗██║   ██║╚════██║╚════██║
██████╔╝╚██████╔╝███████║███████║
╚═════╝  ╚═════╝ ╚══════╝╚══════╝
      a human is in the shell.
   double XP for every command.
```

**[Levels, unlocks, species and bosses →](docs/manual/game.md)**

![The bestiary: the species found so far, the trophy case and the latest attacker cards](docs/images/bestiary.png)

<br>

<img src="docs/images/readme/bar-install.svg" width="100%" alt="">

## Install

You need Ubuntu 22.04 or 24.04 (amd64 or arm64), root, and about 300 MB of RAM. For the AI shell, add a DeepSeek, OpenAI or Claude key, or 2–4 GB of RAM for a local model. Without any of them the shell uses canned answers.

```bash
curl -fsSL https://raw.githubusercontent.com/canardu1/atlas-ice/main/install.sh | sudo bash
```

Press Enter to accept the defaults. Then:

```bash
sudo atlas-ice password                        # the dashboard password
ssh -L 8090:127.0.0.1:8090 you@your-server     # from your computer
```

Open `http://localhost:8090`. With Plesk, the installer can put it on one of your domains over HTTPS instead.

> [!WARNING]
> A ban closes **every** port, the Plesk panel included. Put your own address in the allowlist, and test the traps from another network. Read [Don't lock yourself out](docs/manual/install.md#dont-lock-yourself-out) first.

```text
atlas-ice status            is everything running?
atlas-ice logs              watch them fall in
sudo atlas-ice unban IP     let somebody back in
sudo atlas-ice update       update now
sudo atlas-ice uninstall    unplug it
```

<br>

<img src="docs/images/readme/bar-rules.svg" width="100%" alt="">

## House rules

- **Defense only.** No hacking back, no payloads, no scans. It wastes their time, writes everything down, reports and blocks.
- **Nothing they send ever runs.** Downloads are invented, samples are never executable, and the traps run without root on a read-only system.
- **The AI sees only what attackers type.** Nothing from your server or your sites reaches the provider.
- **The logs are personal data.** They hold addresses and passwords: keep them private.

More in the [security notes](docs/manual/settings.md#security-notes).

<br>

<img src="docs/images/readme/bar-manual.svg" width="100%" alt="">

## The manual

| | |
|---|---|
| **[Start here](docs/manual/start-here.md)** | What it does, what the pages mean and what you have to do, in plain English |
| **[Jack in](docs/manual/install.md)** | Requirements, installer, updates, uninstall, troubleshooting |
| **[The traps](docs/manual/traps.md)** | Every decoy and port, traps for AI agents, canary keys, quicksand |
| **[The fake shell](docs/manual/fake-shell.md)** | Choosing the AI, and the machine it pretends to be |
| **[The main deck](docs/manual/dashboard.md)** | Dashboard, globe, time-lapse, public page |
| **[The decks](docs/manual/decks.md)** | Signal, ICE City, Machine, Perimeter and Cover |
| **[Icebreaker](docs/manual/icebreaker.md)** | Testing your own traps, and repairing what gives them away |
| **[The hunt](docs/manual/hunt.md)** | Dossiers, families, the Lab, AbuseIPDB, weekly report |
| **[The game](docs/manual/game.md)** | XP, unlocks, species, bosses, wall of shame |
| **[Events for a SIEM](docs/manual/siem.md)** | Microsoft Sentinel, Elastic, Splunk |
| **[Dashboard API](docs/manual/api.md)** | Read the numbers from a small display, a script or another program |
| **[Settings and rules](docs/manual/settings.md)** | Commands, every setting, security notes |

## Thank you

- **[MJ94](https://github.com/MJ94)** made the Signal deck charts usable with a keyboard and a screen reader: the [heatmap](https://github.com/canardu1/atlas-ice/pull/141) and the [scope chart](https://github.com/canardu1/atlas-ice/pull/155).
- **[Ben1991](https://github.com/Ben1991)** built the [Home Assistant Bridge](#home-assistant), [documented the dashboard state API](https://github.com/canardu1/atlas-ice/pull/151) and [fixed a false Galah port warning](https://github.com/canardu1/atlas-ice/pull/157) during updates.

## Credits and license

ATLAS//ICE is MIT-licensed. It builds on [Beelzebub](https://github.com/mariocandela/beelzebub) (GPL-3.0) and [CrowdSec](https://github.com/crowdsecurity/crowdsec) (MIT), and ships the optional companions [Galah](https://github.com/0x4D31/galah) (Apache-2.0) and [go-pot](https://github.com/ryanolee/go-pot) (MIT). The tarpit is its own, inspired by [endlessh](https://github.com/skeeto/endlessh) and [endlessh-go](https://github.com/shizunge/endlessh-go). Map data: Natural Earth. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<div align="center">

```text
╔══════════════════════════════════════╗
║  reading this in a shell on port     ║
║  2223? say cheese.                   ║
╚══════════════════════════════════════╝
```

Made by [Atlastech](https://www.atlastech.it)

</div>
