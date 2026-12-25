# The game

XP, levels, cards, bosses and the wall of shame.

[← README](../../README.md) · [The hunt](hunt.md) · **next:** [Settings and rules](settings.md)

[Gamification](#gamification) · [Bestiary](#bestiary) · [Boss fights](#boss-fights) · [Wall of shame](#wall-of-shame)

## Gamification

Defending a server is more fun as a game. Every bot that falls into a trap earns you XP.

| Action | XP |
|--------|----|
| A bot wastes a minute in the tarpit | 1 per minute |
| A bot types a command in the fake shell | 5 |
| An IP gets banned | 25 |
| An attack from a country never seen before | 40 |
| First activity of the day | 5 per streak day, up to 50 |
| You report an address in the lab, or set it aside | 5, for the first 10 a day |
| An address you reported goes offline | its bounty, 50 to 170 |
| An achievement | 150 |
| A weekly challenge | 200 to 400 |

- **Levels and ranks**: from *Script Kiddie Hunter* through *Packet Ghoul*, *Ghost Operator*, *ICE Architect*, *Black Ice* (15), *Daemon Warden* (20) and *Neural Sentinel* (25) to *Zero-Day Oracle* at level 30.
- **58 achievements**, such as *Hourglass* (a bot stuck for over 6 hours), *Took the bait* (someone read the bait credentials), *Not today* (a prompt injection blocked by the AI shell), *Night shift* (100 attacks between 3 and 6 am), *Fooled you* (a bot looked for a honeypot, then kept typing) and *Key keeper* (an SSH key planted in the fake shell). Locked ones show how far you are; four are secret and show only `???` until they happen.
- **Three weekly challenges**, rotating every Monday, and a daily streak.
- **Notifications** when you unlock an achievement, finish a challenge or level up.

![Level, today's XP by source and the weekly challenges](../images/gamification.png)

![The achievements, with the progress of the locked ones](../images/achievements.png)

### Unlocks

Rewards are cosmetic only: every defense is on from level 1.

| Level | Unlock |
|-------|--------|
| 2 | *Synthetic blood* color theme |
| 3 | *Terminal click* sound on every event |
| 4 | *Acid* color theme |
| 5 | *Glitch on bans* effect |
| 6 | *Holographic* globe skin |
| 8 | *Holographic* color theme, *ICE alarm* sound on bans |
| 9 | *CRT curvature* effect |
| 10 | *Green phosphor* color theme |
| 11 | *Infrared* color theme |
| 12 | *Night lights* globe skin |
| 13 | *Midnight gold* color theme |
| 14 | *Sonar ping* sound on every trapped bot |
| 15 | *Scanlines* effect |
| 16 | *Ultraviolet* color theme |
| 17 | *Radar* globe skin |
| 18 | *Digital rain* effect |
| 19 | *Ice white* color theme |
| 20 | *Frost* effect |
| 21 | *Chromatic split on bans* effect |
| 22 | *Thermal* globe skin |
| 23 | *Toxic magenta* color theme |
| 24 | *Bass drop on bans* sound |
| 25 | *Pulse grid* effect |
| 26 | *Typewriter* sound on fake-shell activity |
| 27 | *Aurora* color theme |
| 28 | *Blueprint* globe skin |
| 29 | *Bloom* effect |
| 30 | *Black Ice* color theme |

Animated effects stop when the tab is hidden or the system asks for reduced motion.

![Ranks and the unlocks panel with color themes, globe skins, sounds and effects](../images/unlocks.png)

The brain computes XP on the server and keeps it in `/var/lib/atlas-ice/state.json`. Your choice of theme, skin and effects is saved in your browser.

## Bestiary

Every attacker becomes a collectible card, with a generated name such as *Hungry Crypto Miner #412*, its country, the time it lost in the tarpit, the passwords it tried and the commands it typed. What it does decides its species:

| Rarity | Species |
|--------|---------|
| Legendary | AI Operator, Human Operator, Rogue Agent |
| Epic | Ransomer, Heist Crew, Prompt Whisperer |
| Rare | Container Hijacker, Trace Eraser, Squatter, Session Thief, Credential Thief, Secret Hunter, LLMjacker, Vector Raider |
| Uncommon | Crypto Miner, Botnet Recruiter, Tarpit Sleeper, Maze Crawler |
| Common | Dropper, Recon Drone, Login Hammer, Password Sprayer, Door Knocker |

An attacker that does several things counts for every species it shows; its card wears the rarest. Each new species earns XP, and finding 8 of the 23 unlocks *Zoologist*.

Thousands of bots pass through every week, so the bestiary keeps counts, not every bot:

- **Trophy case**: the best specimen of each species (the longest in the tarpit, the most commands typed) is kept for good. It is replaced only when a stronger one shows up.
- **Latest cards**: the 24 most recent attackers that did something worth a card. The plain door knockers, the vast majority, only add to the count.
- The brain keeps at most 300 cards, so memory and the state file stay small.

![The bestiary: 22 species to discover, the trophy case and the latest attacker cards](../images/bestiary.png)

## Boss fights

Scripts fire commands at a steady pace. People pause, think and change direction. When the brain sees that rhythm in the fake shell — or the SSH client is a human one like PuTTY — a **boss** has arrived: an alarm sounds, the card becomes a legendary *Human Operator*, every command is worth double XP and the session is saved in the boss archive, where you can replay it. The live view and the dossier say **HUMAN** and why. By default humans are left playing so you can watch; `HUMAN_BAN=true` bans them on the spot instead.

![The boss alert](../images/boss-alert.png)

![A boss fight replayed in the fake shell](../images/boss.png)

Spotting a human by rhythm alone is a guess: expect the odd miss or false alarm.

## Wall of shame

Every week the dashboard collects the most tried passwords, the most patient bot, the most creative command, the most typed commands, the species of the week, the ransom notes left in the fake databases, the prompts sent to the stolen GPU and the wallets bots tried to drain the fake funds into. Last week's wall stays one click away. **Download image** makes a 1200×630 picture ready for LinkedIn or a blog post, with addresses masked.

![The wall of shame: top passwords, the most patient bot, the most creative command, the ransom notes, the stolen GPU prompts and the wallets, next to the boss archive](../images/wall.png)

The shareable image:

![The downloadable wall of shame image, 1200×630](../images/wall-share.png)

---

[← README](../../README.md) · [The hunt](hunt.md) · **next:** [Settings and rules](settings.md)
