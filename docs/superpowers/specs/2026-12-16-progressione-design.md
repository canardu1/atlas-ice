# Più livelli, achievement e sblocchi — design breve

Data: 2026-12-16 · Branch: `feat/more-progression`

## Perché

Sul server il gioco è al livello 10 (circa 10.100 XP) e il livello 10 dà l'ultimo sblocco: da lì in poi salire di livello non porta più nulla. Restano un solo grado da raggiungere ("Black Ice", livello 15) e 15 achievement su 23, alcuni rarissimi. Nessun achievement riguarda quello che il sistema rileva da questa settimana: chiavi SSH piantate, bot che cercano honeypot, ricerche di infrastrutture AI, downloader rinominati, paese GeoIP diverso da quello del registro. L'utente vuole di nuovo qualcosa da inseguire.

## Scelte (approvate dall'utente)

- **Sblocchi solo estetici**, come oggi: ogni difesa resta attiva dal livello 1.
- **Approcci considerati.**
  - **Solo nuovi achievement:** scartato, perché la barra dei livelli resterebbe senza premi.
  - **Sblocchi di funzioni** (viste o analisi della dashboard dietro un livello): scartato dall'utente in favore degli estetici. Nasconderebbe informazioni di difesa.
  - **Gradi fino al 30, uno sblocco per livello dall'11 al 30, una ventina di achievement:** scelto.
- **Regola fissa:** ogni achievement scatta solo con eventi reali degli attaccanti, mai con traffico che noi potremmo generare sulle trappole.

## Gradi

La curva degli XP resta la stessa (`100·(L−1)·L`). Ai gradi di oggi (1, 4, 7, 10, 15) si aggiungono:

| Livello | Grado | XP |
|---|---|---|
| 20 | Daemon Warden | 38.000 |
| 25 | Neural Sentinel | 60.000 |
| 30 | Zero-Day Oracle | 87.000 |

## Sblocchi, uno per livello dall'11 al 30

| Lv | Tipo | Nome | Cosa fa |
|---|---|---|---|
| 11 | tema | Infrared | `#ff5a1f` |
| 12 | globo | Night lights | punti caldi ambra, reticolo scuro |
| 13 | tema | Midnight gold | `#ffc94a` |
| 14 | suono | Sonar ping | ping morbido a ogni nuovo attacco |
| 15 | effetto | Scanlines | righe orizzontali leggere su tutta la pagina |
| 16 | tema | Ultraviolet | `#7a5cff` |
| 17 | globo | Radar | punti verdi e reticolo verde scuro |
| 18 | effetto | Digital rain | pioggia di caratteri molto tenue dietro la pagina |
| 19 | tema | Ice white | `#e8f6ff` |
| 20 | effetto | Frost | bordo brinato sui riquadri |
| 21 | effetto | Chromatic split | a ogni ban i testi si sdoppiano rosso/ciano per un istante |
| 22 | globo | Thermal | punti da arancio a rosso, reticolo rosso scuro |
| 23 | tema | Toxic magenta | `#ff3ad7` |
| 24 | suono | Bass drop | colpo grave a ogni ban |
| 25 | effetto | Pulse grid | griglia al neon che pulsa lenta sullo sfondo |
| 26 | suono | Typewriter | tasto di macchina da scrivere a ogni comando nella shell finta |
| 27 | tema | Aurora | `#5cffd6` |
| 28 | globo | Blueprint | reticolo e punti bianchi su sfera blu |
| 29 | effetto | Bloom | alone luminoso sui numeri grandi |
| 30 | tema | Black Ice | `#9ad8ff` |

Gli effetti animati (pioggia, griglia, scanline in movimento) rispettano "riduci movimento" e si fermano quando la scheda è nascosta, come le animazioni esistenti.

## Achievement nuovi (20, totale 43)

Ogni nuovo achievement vale 150 XP, come gli altri.

**Dall'intelligence di questa settimana**

| id | Nome | Condizione |
|---|---|---|
| paranoid | Paranoid crowd | 10 comandi che cercano un honeypot |
| seen_through | Fooled you | un bot cerca l'honeypot e poi digita altri 5 comandi |
| key_keeper | Key keeper | una chiave SSH piantata nella shell finta |
| keyring | Keyring | 10 chiavi SSH piantate |
| masquerade | Masquerade | un curl o wget rinominato catturato |
| ai_hunters | AI hunters | 50 ricerche di infrastrutture AI |
| passport | Passport check | 10 IP con paese GeoIP diverso da quello del registro |

**Livelli più alti di quelli esistenti**

| id | Nome | Condizione |
|---|---|---|
| cartographer | Cartographer | attacchi da 60 paesi |
| atlas | Atlas | attacchi da 100 paesi |
| glacier | Glacier | 5.000 IP bannati |
| permafrost | Permafrost | 20.000 IP bannati |
| storyteller | Storyteller | 2.000 comandi nella shell finta |
| time_thief | Time thief | 5.000 ore sprecate dai bot |
| iron_will | Iron will | 30 giorni di fila |
| graveyard | Graveyard shift | 1.000 attacchi tra le 3 e le 6 |
| minotaur | Minotaur | un crawler legge 10.000 pagine del labirinto |
| poacher | Poacher | 10 bot provano a rubare la GPU o la chiave AI finte |

**Segreti** (nome e descrizione appaiono come "???" finché non scattano)

| id | Nome | Condizione |
|---|---|---|
| ghost_shell | Ghost in the shell | un solo attaccante digita 100 comandi |
| eternal_sleep | Eternal sleep | un bot resta nel tarpit 72 ore |
| bestiary_master | Bestiary master | 20 specie nel bestiario |

## Dove si aggancia

- `brain/game.go`:
  - nuovi contatori in `Game`: `HPChecks`, `SeenThrough`, `Keys`, `Aliases`, `AIProbes`, `MaxCmdsIP`;
  - un valore calcolato, `gapIPs`;
  - i nuovi gradi, sblocchi e achievement;
  - un campo `Secret` sugli achievement;
  - `gameView` nasconde nome e descrizione dei segreti non sbloccati.
- I contatori crescono dove il dato nasce già:
  - `bestCommand` per i controlli honeypot, per "Fooled you" (il profilo ricorda a quanti comandi era al primo controllo) e per i comandi per IP;
  - `keysIn` per chiavi e downloader rinominati;
  - `aiProbe` per le ricerche AI.
- `gapIPs` si ricalcola al massimo ogni 10 minuti con `countryGaps` sugli IP noti.
- `brain/public/index.html`:
  - i nuovi sblocchi passano dagli stessi pulsanti di oggi;
  - temi tramite `--cy`;
  - skin del globo da una tabella di palette;
  - effetti continui come classi su `body`;
  - effetti e suoni legati agli eventi in `fx()` e nel flusso dei comandi;
  - le icone dei nuovi achievement riusano quelle esistenti.

## Non obiettivi

- Nessun cambio alla curva degli XP né agli XP già guadagnati. Un achievement nuovo che i contatori esistenti già soddisfano scatta al primo evento dopo l'aggiornamento, con il suo toast e i suoi 150 XP. I contatori nuovi partono da zero: chiavi, controlli honeypot e downloader rinominati visti prima dell'aggiornamento non contano.
- Nessuna nuova sfida settimanale.
- La pagina pubblica continua a non mostrare gradi e sblocchi.

## Lasciato a chi costruisce

- Le icone SVG da riusare per ciascun achievement nuovo.
- I parametri esatti delle palette del globo e degli effetti CSS, purché leggeri e coerenti con lo stile attuale.
