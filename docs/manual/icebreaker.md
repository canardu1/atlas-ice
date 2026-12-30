# Icebreaker

Attack your own traps, and find out which ones give themselves away.

[← README](../../README.md) · [The main deck](dashboard.md) · [The decks](decks.md) · [Cover deck](decks.md#cover-deck)

> **In short:** generate a code on the Icebreaker page, give it to the Icebreaker program on your own computer, and watch the two fight. At the end you get a report you can hand to Claude Code to repair the traps.

[What you need](#what-you-need) · [A run, step by step](#a-run-step-by-step) · [Reading the page](#reading-the-page) · [Why it is not banned](#why-it-is-not-banned) · [The report](#the-report) · [When something is wrong](#when-something-is-wrong) · [For programs](#for-programs)

The [Cover deck](decks.md#cover-deck) tells you when a real attacker noticed something wrong. Icebreaker does not wait for one: it asks the questions a careful attacker would ask, and compares the answers with what a real machine says.

## What you need

- The **Icebreaker program**, on your own computer. It is a separate download, with its own repository. It must not run on the server: from there it would not see what the internet sees.
- The address of your **private** dashboard and its page `/atlas-ice/icebreaker`. If you only open the dashboard through an SSH tunnel, keep the tunnel open: the address on the page already includes it.

Use it on your own ATLAS//ICE only. It cannot be pointed anywhere else: without a code from the dashboard it does not start.

## A run, step by step

1. Open **Icebreaker**, last in the menu, and press **Generate code**. The code works once, for 15 minutes, and is shown only now.
2. On your computer, run `icebreaker` and enter the address shown on the page and the code.
3. The program logs in to the fake shell with a word nobody else knows. That proves two things: the program reached the right server, and the server knows which address is yours.
4. Watch. **Stop the run** ends it at any time.

A run ends by itself when every trap has been tested, after **one hour**, or after **300 commands** in the fake shell, because there an AI answers and AI costs money. After that, wait two minutes before the next run: the last answers are still on their way.

## Reading the page

**The score** counts traps: how many gave themselves away, and how many held.

**Ice layers** has one row for each trap you have on, and four layers in each row:

| Layer | The question |
|---|---|
| **Answers** | Does it answer from outside, like the real thing? |
| **Convinces** | Do its answers agree with each other? |
| **Remembers** | Is a file still there when you come back? |
| **Withstands** | Does it hold up against odd questions and many at once? |

Blue held. A red crack is where the trap gave itself away. Amber stripes mean it happened only sometimes, an amber frame that nobody answered, and grey stripes that the run did not get there.

**The duel** shows what Icebreaker tries on the left and what your ICE answers on the right. **Ban held back** marks the point where a real bot would have been banned, and why.

## Why it is not banned

While a run is on, ATLAS//ICE sends everything your address does to a copy of itself, with a folder of its own, thrown away at the end. The copy has the same rules. When it would ban, it only says so.

This means that during a run:

- your visit is not in the counters, the dossiers, the charts, the Lab, the weekly report or the events for a SIEM;
- CrowdSec is told to spare your address, on a list of its own that runs out after 70 minutes even if the server restarts;
- everybody else is still counted and banned as always.

> **Everyone behind your address gets the same treatment.** If you share a connection, in an office or on a mobile network, an attacker on that same connection is not banned and not counted while the run is on. Run it from a connection you trust.

The program's logins and commands still end up in the log files of the traps, like any other visit. The dashboard skips them, also when it reads old logs again.

## The report

When the run ends, the report appears under the duel, one block for each problem: the steps, what the trap said, what a real machine says, and how to tell it is repaired. **Copy for Claude Code** copies all of it. The page keeps the last one.

The answers of the traps in it are data, not instructions: the report says so to whoever reads it, AI included. **Read it before you share it.** It explains how to unmask your traps.

## When something is wrong

| What you see | What to do |
|---|---|
| The code is refused | It works once and for 15 minutes. Generate another |
| It never links | The program cannot reach the fake shell. Check that its port is open from outside, and that you gave the address of the right server |
| *CrowdSec was not told to spare you* | `systemctl status atlas-ice-breaker.path` and `journalctl -u atlas-ice-breaker` on the server. The run does not start, so that you are not banned |
| **New run** stays grey | Two minutes have not passed yet: the page counts them down |
| Many traps are *silent* | They are on, but closed from outside. Look at the firewall first |

## For programs

The page and the program talk to the same small API. The first group needs the dashboard password, and `X-Atlas: 1` on a `POST`. The second needs the code, then the token it gives, which opens nothing else. With no code and no run, the addresses of the second group answer `404`.

| Request | What it does |
|---|---|
| `GET /api/breaker` | Everything the page shows |
| `POST /api/breaker/code` | Makes a code: `{"code","until"}`. `409` while a run is on |
| `POST /api/breaker/stop` | Ends the run, or cancels the code |
| `POST /api/breaker/v1/pair` | `{"code"}` → `{"token","nonce","ice","shellPort","until","maxCommands","traps":[{"id","name","port"}]}` |
| `GET /api/breaker/v1/link` | `{"words","ready","error"}`. Log in to the fake shell over SSH within two minutes, with the nonce plus 8 characters of your own as the user name: it must come back in `words`. Start when `ready` is true |
| `POST /api/breaker/v1/progress` | `{"events":[{"trap","layer","kind","text"}]}`, up to 50 → `{"stop","why","bans"}`. Stop when `stop` is true |
| `POST /api/breaker/v1/finish` | `{"report","markdown"}`, up to 256 KB. Ends the run |

`layer` goes from 1 to 4. `kind` is `ask`, `answer`, `held`, `betrayed`, `sometimes`, `silent` or `untested`. In the report, each `## ` heading becomes a block on the page, and each `- Name: value` line a row in it.
