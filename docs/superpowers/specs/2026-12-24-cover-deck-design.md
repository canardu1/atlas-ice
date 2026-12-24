# Cover deck: la copertura regge? Design

Data: 2026-12-24 · Branch: `feat/cover-deck` · Stato: approvato e costruito in locale

## Perché

Machine deck dice se il server sta bene, Perimeter deck se il server vero è al sicuro. Nessuna pagina dice se gli
attaccanti **credono ancora** alla finta macchina, e che cosa la tradisce. Finora lo si scopriva leggendo le sessioni a mano.

I log dal 14 al 24 dicembre 2026 (188 visite da 159 indirizzi) mostrano che la domanda ha risposte utili:

- A una batteria di prove `wc -c < /proc/meminfo` e `stat -c %s /bin/ls` rispondiamo che il file non esiste.
  17 indirizzi l'hanno visto. Riprodotto in locale sulla v1.32.0: il difetto c'è ancora.
- 9 indirizzi hanno cercato Cowrie e Kippo; 8 visite su 9 sono andate avanti.
- 11 indirizzi chiudono con `echo Hi | cat -n`.
- Un programma è tornato da 36 indirizzi, un altro da 14.

## Approcci

- **Regole sui log (scelto).** Il brain rilegge i comandi già registrati e applica regole fisse. Gratis, ripetibile, e
  il testo degli attaccanti non arriva a nessun modello.
- **Un'AI che giudica ogni sessione.** Troverebbe crepe nuove, ma costa, sbaglia e legge testo ostile.
- **Una seconda macchina vera per confronto.** La più precisa, ma un server in più da tenere.

## Cosa si vede

Pagina `/cover`, a parte come le altre due. In alto una riga di stato: **Cover holds**, oppure quante crepe sono aperte.

1. **Polygraph.** Uno spettrogramma: tutte le visite sovrapposte dal primo comando, una riga per comando (nove famiglie),
   una colonna per tratto di tempo fino a 10 minuti e oltre. Più luce, più volte scritto; × rossa dove abbiamo risposto
   male. Un pulsante per programma ne isola l'impronta; "Listen" la suona. Sotto, visite e risposte sbagliate per giorno.
   Si parte dal primo comando e non dal login: il log ha solo secondi interi e il login non si trova per tutte le visite.
   La fine della visita quasi mai è registrata: la fascia viola segue l'ultimo comando.
2. **Cracks.** Le risposte che un Linux vero non darebbe: comando, risposta nostra, risposta giusta, quanti indirizzi
   l'hanno vista, ultima volta. *Open*: succede ancora. *Waiting*: dopo l'ultimo aggiornamento nessuno l'ha più chiesto.
   *Mended*: richiesto e risposto bene.
3. **Interrogation.** Come ci mettono alla prova e se poi vanno avanti: nomi di honeypot, batterie di prove, controlli
   sulla macchina virtuale, `echo`, seconda password a caso.
4. **Walkouts.** Ogni programma confrontato con le proprie visite. In ambra quelle finite sotto la metà del solito.
5. **Wish list.** File e programmi chiesti e non trovati, per numero di indirizzi, con i percorsi web senza risposta.
6. **Comebacks.** Programmi che tornano da indirizzi diversi, giorno per giorno, e le visite più lunghe del solito.

## Regole

- **Solo privata.** Nessuna rotta sotto `/public/`: dire dove cadiamo aiuterebbe gli attaccanti.
- **Indizi, non prove.** Una visita corta può essere solo una connessione caduta. La pagina lo scrive, e solo una
  crepa cambia la riga di stato.
- **"L'ultimo comando prima dell'uscita" non si mostra.** Provato sui dati: quasi sempre lo script ha solo finito.
- **Una crepa si riconosce da regole con esempio e prova**: file e comandi che ogni Ubuntu ha, dati per mancanti;
  messaggi che nessun programma scrive; risposte vuote dove è impossibile; la stessa domanda con due risposte diverse.
  `lockr: command not found` è giusto e non è una crepa.
- **Visita:** comandi dello stesso indirizzo senza pause oltre 30 minuti. **Programma:** stessi primi due comandi, con
  numeri e link ignorati, o un nome di `tools.go`. Servono almeno 4 visite per parlare di "solito".
- **Memoria:** al primo avvio si rileggono i log sul disco (circa 10 giorni), poi si aggiorna a ogni comando. In
  `cover.json` resta una riga per visita, per 90 giorni e al massimo 5.000 visite; i totali si calcolano da lì.
  I comandi dello spettrogramma, con le password mascherate, restano 15 giorni, al massimo 30.000.
- **Solo la shell SSH.** Quella Telnet finge un piccolo router e molti comandi le mancano apposta.
- **Aggiornamenti:** le crepe viste prima dell'ultima versione installata passano a *Waiting*, perché potrebbe averle
  corrette. Tornano *Open* alla prima risposta sbagliata.
- **Testo degli attaccanti** sempre tagliato, ripulito e con password e chiavi mascherate.
- Nessuna connessione verso l'esterno, nessun ban, nessuna modifica alle trappole.

## Insieme al deck

- Correggere le due crepe aperte: lettura con `<` da `/proc` e opzioni di `stat -c`.
- Costruendolo ne è uscita una terza, trovata dal deck sui log veri: `cat /etc/shadow /etc/passwd` diceva che mancavano
  entrambi (64 volte da un solo indirizzo). Corretta anche questa: patch `0022`.
- Una prova automatica che rigioca le batterie viste contro la finta shell e fallisce se compare una crepa.

## Limiti

- Trova le crepe previste dalle regole; una nuova va prima riconosciuta da qualcuno.
- La risposta giusta la scrive la regola, non un server vero.
- La seconda password a caso si conta da ora in poi: nei vecchi log si confonde con i tentativi a raffica.

## Aggiunta: il riassunto per chi migliora le trappole

Il pulsante **Copy briefing** copia una pagina di testo (`/api/cover/briefing`, privata) scritta con regole fisse, senza AI:
crepe aperte con la riga in cui sono comparse, tenuta dell'ultimo aggiornamento, dove finiscono le visite brevi, cose
cercate e assenti, programmi mai visti prima.

- **Il testo è degli attaccanti e chi legge può essere un'AI.** I comandi sono citati su una riga, tagliati e dichiarati
  dati; quelli che sembrano ordini a un'AI vengono tolti. Il filtro non può riconoscerli tutti: il riassunto propone,
  decide il proprietario.
- **Fuori** indirizzi IP e link; password mascherate.
- **Con meno di tre casi** scrive che sono troppo pochi per decidere.
- Nessun invio automatico.
