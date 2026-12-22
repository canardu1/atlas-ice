# Guida del Laboratorio — design

Data: 2026-12-22 · Stato: **approvato il 2026-12-22** · Base: ramo `feat/trace` (Decode e Trace) · Anteprima: `2026-12-22-guida-lab-anteprima.html` (dati inventati)

## Perché

Il Laboratorio dà per scontato che si sappia leggere uno script di shell e che cosa fare dopo. Chi lo apre la prima volta si ferma. La guida deve dire **che cosa fare adesso**, con parole semplici, senza risolvere il caso.

**Non obiettivi:** IA, costi, invio di dati all'esterno, indicare il frammento giusto in Trace, suggerire la tecnica o il verdetto di un reperto vero.

## Strade considerate

| Strada | Pro | Contro |
|---|---|---|
| **Una riga che cambia con lo stato della pagina** (scelta) | sempre pertinente, occupa poco | va aggiornata se cambia la pagina |
| Una pagina di istruzioni | semplice | nessuno la legge mentre lavora |
| Un aiuto con l'IA su richiesta | spiega ogni comando | costa, può sbagliare: l'utente ha scelto **solo la guida** |

## Che cosa si vede

1. **"Next"**, una riga in cima ad Autopsy e una in cima a Trace. Dice una sola mossa.
   - Autopsy segue i passi in ordine: decodifica, tecnica, verdetto, nome, salva. Un passo già etichettato non viene più segnalato, così un testo che nessuno strumento apre non blocca la guida.
   - Per un testo codificato suggerisce quale strumento provare per primo, dalla forma del testo.
   - Trace dice come si gioca e, dopo una risposta, perché non basta e che cosa cercare.
2. **Le tecniche spiegate**: una frase sotto il menu quando se ne sceglie una. Sono 14.
3. **Practice case**: la stessa pagina, con due attacchi inventati. Si decodifica, si etichetta, si dà un nome e si trova il legame.
   - Un avviso resta visibile: tutto è inventato, niente XP, niente viene salvato.
   - Finché non c'è un ceppo nel catalogo, la guida lo propone. Il pulsante resta sempre tra i reperti e si può rifare quante volte si vuole.
   - Uscendo si ritrovano i reperti veri e le etichette già messe.

## Come

- Tutto in `brain/public/lab.html`. **Nessuna modifica al server** e nessun dato nuovo in `lab.json`.
- Il caso di prova risponde da solo dentro la pagina: mentre è attivo, nessuna richiesta di reperti, verdetti o legami parte verso il server.
- Non si entra né si esce durante un salvataggio, un controllo o la modifica di un ceppo.
- Un aggiornamento dal server durante la prova non tocca il caso; i reperti nuovi compaiono all'uscita.
- Testi inseriti solo come testo, come nel resto della pagina. IP riservati alla documentazione.

## Verifiche

- Un test controlla che ogni tecnica del server abbia la sua frase e che ogni frase abbia la sua tecnica.
- Un test controlla che durante la prova `post` e `load` non chiamino il server.
- Nel browser: tutto il caso di prova, ogni messaggio della guida, uscita a metà, 375 px, tastiera.
- README: due frasi nella sezione Lab.
