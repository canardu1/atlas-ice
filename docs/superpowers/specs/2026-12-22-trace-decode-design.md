# Trace e Decode: collegare e decodificare nel Laboratorio — design

Data: 2026-12-22 · Stato: **approvato il 2026-12-22**, da realizzare · Base: v1.26.0 · Anteprima: `2026-12-22-trace-decode-anteprima.html` (dati inventati)

## Perché

Il Laboratorio dice *che cosa* è nuovo. Non dice se due attacchi diversi vengono dalle **stesse mani**. A volte la prova c'è, ma è nascosta: nei registri veri, un cron su Redis e un container su Docker scaricano dalla stessa cartella, e si vede solo togliendo il base64.

- **Decode**: nell'autopsia, togliere uno strato alla volta a un testo codificato.
- **Trace**: scegliere due pezzi e indicare il frammento che li collega. Il programma controlla se la prova regge.

**Non obiettivi:** scaricare o eseguire ciò che si trova, contattare server altrui, bannare, sostituire le Botnet families.

## La prova sui dati veri

Lettura dei registri dal 14 al 22 dicembre.

| Misura | Risultato |
|---|---|
| Testi codificati, distinti | 5: quattro con uno strato, uno con due (base64 e gzip) |
| XOR, ROT13, cifratura | nessuno trovato |
| Gruppi di IP con prove forti in comune | 7 (59 IP su 1.510), **già trovati dalle famiglie** |
| Coppie di reperti con un frammento raro in comune | 24 su 32 reperti |
| di cui convincenti, a mano | **circa 3**, uno solo dopo la decodifica |

Conseguenze:

1. **Trace non collega IP.** Le famiglie lo fanno già. Collega **reperti e ceppi**.
2. **È un gioco lento:** oggi circa 3 legami, poi forse pochi al mese. Per questo è una sezione del Laboratorio, non una pagina propria, e non promette una partita al giorno.
3. **La rarità da sola inganna.** `alpine`, `chpasswd`, `x86_64`, `HISTFILE`, `privileged` e `postgres` sono rari nei registri ma non provano niente. Serve anche un elenco di parole comuni.

Il conteggio a mano è mio, su pochi casi: è un'indicazione. Fino alla v1.25.1 le esche tagliavano gli script lunghi, quindi i testi codificati potrebbero essere di più.

## Decode

Un passo con un testo che sembra codificato mostra **Decode**. Si apre un banco con gli attrezzi Base64, Hex, URL, Gzip e XOR a un byte (con una manopola da 1 a 255).

- L'utente sceglie l'attrezzo. Se è sbagliato, lo strato resta com'è e il banco lo dice.
- La catena resta visibile (`base64 → gzip`) e si può tornare indietro.
- Il risultato si salva con il reperto e Trace può usarlo.
- La conversione è reale e la fa **il server**, sul testo registrato: così è scritta una volta sola e le password sono mascherate prima di arrivare alla pagina. Le cifrature vere non si aprono, e il banco non finge di riuscirci.
- Niente XP: è un attrezzo.

## Trace

1. La lavagna mostra i ceppi (i 12 più recenti), i pezzi scelti e quelli collegati. Gli altri reperti in attesa stanno in un elenco sotto: tutti insieme, 32 oggi, coprirebbero la lavagna.
2. Si scelgono due pezzi: i testi compaiono fianco a fianco, divisi in frammenti cliccabili.
3. Si clicca il frammento che li tradisce. Il programma risponde:

| Risposta | Quando |
|---|---|
| **Holds** | È in entrambi, non è una parola comune e nessun altro attaccante lo usa |
| **Weak** | È in entrambi, ma lo usa anche qualcun altro, fino all'1% degli attaccanti |
| **Proves nothing** | È comune, lo usano in troppi, oppure manca in uno dei due |

La risposta dice sempre il numero: "2 altri attaccanti su 894". Solo **Holds** crea il legame. I pezzi collegati formano un **gruppo**, a cui l'utente dà un nome.

Il programma non suggerisce mai dove guardare. I legami già noti, per un IP in comune o tra una variante e il suo ceppo, sono disegnati tratteggiati, gratis e senza XP.

"Holds" vuol dire **indizio solido, non prova di identità**: due persone possono usare lo stesso script preso in rete. La pagina lo scrive.

**Gioco:** 30 XP se il primo frammento provato regge, 10 se ne servono di più. Due obiettivi: primo legame, e un legame tra due trappole diverse.

## Approcci

| Approccio | Pro | Contro |
|---|---|---|
| **A. Sezione del Laboratorio, su reperti e ceppi** (proposto) | Nessun doppione, usa ciò che già si studia, poco da costruire | Pochi legami all'inizio |
| B. Pagina propria con gli IP come nodi | Molto scenografica | Rifà le famiglie: 7 gruppi già noti |
| C. Legami trovati in automatico | Nessuna fatica | Toglie il gioco, e la rarità da sola sbaglia spesso |

## Dati e sicurezza

- `lab.json` guadagna: catene di decodifica per reperto e ceppo, legami (due pezzi, frammento, data) e nomi dei gruppi. Un file della v1.26.0 si legge senza conversioni.
- I reperti collegati e poi chiusi come rumore perdono il legame; quelli diventati ceppo o variante lo passano al ceppo.
- Il conteggio di un frammento rilegge i registri al momento (24 MB il 22 dicembre), anche dentro i testi codificati. Niente indice in memoria: con un tetto, un frammento dimenticato sembrerebbe unico. Vale quindi per i registri ancora presenti, circa 14 giorni, e la pagina lo dice.
- **Bombe di decompressione:** Gzip si ferma a 64 KB di risultato. Al massimo 8 strati per testo.
- `lab.json` conserva solo la catena di attrezzi: il testo si ricalcola ogni volta dall'originale.
- Testi ostili: solo come testo, caratteri invisibili resi visibili, link non cliccabili. Le password restano mascherate anche dopo la decodifica e non sono frammenti utilizzabili.
- Solo pagina privata, stesse protezioni delle altre API.

## Test

- Decode: ogni attrezzo, due strati, attrezzo sbagliato, base64 troncato, gzip che si espande oltre il limite, catena non valida.
- Trace: le sei parole ingannevoli viste sopra danno **Proves nothing**; una cartella rara visibile solo dopo Decode dà **Holds**.
- Legami: niente doppioni, passaggio al ceppo, rumore, due schede aperte.
- XP una sola volta per coppia. Nulla sulla pagina pubblica.
- Browser a 1280 e 375, e con la sola tastiera.

## Consegna

1. **Decode**: serve anche da solo.
2. **Trace**: lavagna, controllo dei frammenti, gruppi.

## Cambiato scrivendo il piano

- Decodifica sul server invece che nel browser.
- Conteggio dai registri al momento invece che da un indice in memoria.
- Una variante e il suo ceppo valgono come già collegati: niente XP facili.
- Decode anche sui ceppi già nel catalogo, che altrimenti non si potrebbero più aprire.
