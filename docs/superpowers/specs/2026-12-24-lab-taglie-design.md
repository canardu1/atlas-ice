# Lab: taglie e FLATLINE

Aggiunta a `2026-12-24-lab-takedown-design.md`. Bozza cliccabile approvata dall'operatore prima di scrivere il codice.

## Perché

Il Lab funziona ma non dà soddisfazione: segnalare e controllare sono due bottoni, e il momento che conta (il server si spegne) passava con un messaggio di una riga.

**Obiettivo:** far desiderare lo spegnimento, non l'invio.

**Non obiettivi:** classifiche, serie giornaliere, premi per il numero di segnalazioni. URLhaus chiude gli account di chi manda robaccia.

## Approcci

1. **Taglia per indirizzo, pagata allo spegnimento** (scelto).
2. Punti per ogni segnalazione. Premia la quantità: scartato.
3. Solo l'animazione, senza punti. Non aiuta a scegliere da dove cominciare.

Rimandati: boss (gli indirizzi più usati) e bacheca dei server spenti, quando ce ne sarà qualcuno.

## Regole (`brain/bounty.go`)

- **Taglia:** 50 di base, +5 per ogni altro attaccante fino a 50, +20 se il file viene eseguito, +20 se era nascosto, +30 se URLhaus non lo conosceva. Massimo 170.
- **Si blocca alla prima segnalazione.** Se prima si è scritto al provider e poi si manda a URLhaus, si aggiunge il +30. Annullare l'unica segnalazione la riapre.
- **Si paga una volta sola**, quando URLhaus vede l'indirizzo offline dopo averlo visto funzionare dopo la segnalazione. Sostituisce i 60 XP fissi. Quelli già pagati restano a 60 e non vengono annunciati.
- **Decidere paga 5 XP**, uguali per segnalare o scartare, una volta per indirizzo, per i primi 10 al giorno. Annullare non li toglie e rifare non li ripaga. Gli indirizzi fuori dalla coda non pagano.
- **"Visto spegnersi"** resta sul server: l'avviso verde compare finché l'operatore non guarda, e fino ad allora il totale sulla pagina non svela il premio.

## Pagina

Taglia e ore rimaste su ogni riga, rosse sotto le 8. Sul bersaglio la somma e tre passi: *Decide*, *In play*, *Flatline*. Il battito scorre finché l'indirizzo è acceso; allo spegnimento le luci cadono un piano alla volta in tre secondi, la linea diventa piatta, arriva il timbro e gli XP salgono. Con le animazioni ridotte si vede subito il risultato. Un indirizzo cifrato mostra "?" finché non viene aperto.
