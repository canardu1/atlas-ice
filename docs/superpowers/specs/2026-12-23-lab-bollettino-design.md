# Lab: da esercizio a bollettino

Sostituisce la pagina di `2026-12-22-laboratorio-design.md` e la guida di `2026-12-22-guida-lab-design.md`. La raccolta delle scoperte non cambia.

## Perché

In nove giorni su un server vero il Lab ha raccolto 38 scoperte e nessuna è stata analizzata. Chiede all'operatore di etichettare ogni passaggio, nasconde ciò che le regole sanno già, mette sullo stesso piano un malware e un `delete ubuntu15`, e mostra cinque volte lo stesso attacco se arriva da cinque indirizzi.

**Obiettivo:** capire in dieci secondi cosa è successo di nuovo e se conta. Nessun compito obbligatorio.

**Non obiettivi:** nessun LLM (il testo degli attaccanti non deve poter influenzare la spiegazione), nessun download dei file, nessun ban o segnalazione automatica, nessuna pagina pubblica.

## Approcci

1. **Bollettino** (scelto dall'operatore): ogni attacco arriva già spiegato, raggruppato e ordinato.
2. Ritocco leggero: etichette già compilate. Meno lavoro, ma resta un esercizio.
3. Togliere il Lab e mettere tre scoperte nel report settimanale. Si perdono catalogo e collegamenti.

## Cosa fa il server

- **Spiegazione** (`labbrief.go`): regole fisse trovano i fatti di ogni script (scarica, resta con un timer, lascia una chiave…) e ne fanno una frase. I passaggi non riconosciuti vengono contati e detti. Il testo codificato viene aperto in automatico quando si può.
- **Server del malware:** nome o indirizzo, porta e file, presi dagli URL. Fuori gli indirizzi privati; i servizi usati da tutti (GitHub, Pastebin…) si mostrano ma non vanno nell'elenco da copiare e non collegano nulla.
- **Casi:** le scoperte si uniscono da sole se condividono un server, una chiave SSH, una cartella inventata nell'URL, l'indirizzo dell'attaccante o un legame fatto a mano. Il motivo è sempre scritto. È un indizio, non una prova di chi sia.
- **Da guardare / Minori:** da guardare se scarica o carica un file, lascia una chiave, usa l'hardware, o torna. Il resto nel cassetto. I più recenti in cima: chi torna risale da solo.
- **Ritorni:** una visita già nota che corrisponde a una scoperta in attesa ne aumenta il conto. Al primo avvio il conto si ricostruisce dai log ancora su disco.
- **Nome e scarto** valgono per tutto il caso, senza etichette: le mette il server.

## Cosa mostra la pagina

1. *Worth a look*: schede con frase, percorso (guarda, entra, resta, si nasconde, guadagna), server, file, ritorni e collegamenti. Tre azioni: mostra i comandi, dagli un nome, non mi interessa (con annulla).
2. *Malware servers*: elenco da copiare.
3. *Known attackers*: il catalogo.
4. *Small stuff*: cassetto chiuso.

Decode e il confronto tra due script restano dentro i comandi del singolo attacco. Via la guida, il caso di prova, la lavagna e gli XP dalla pagina; gli obiettivi del gioco restano raggiungibili.

## Sicurezza

Tutto ciò che viene da un attaccante entra nella pagina come testo, mai come HTML né come link. L'elenco da copiare contiene solo lettere, cifre, punti, trattini e porta. Le password restano mascherate.
