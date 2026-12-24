# Lab: trovo un indirizzo, lo segnalo, vedo se si spegne

Sostituisce la pagina di `2026-12-23-lab-bollettino-design.md`. La raccolta delle scoperte (`lab.json`) non cambia e non viene cancellata.

## Perché

Il bollettino spiegava gli attacchi ma non portava a fare nulla. L'unica azione utile con quei dati è far spegnere i server da cui parte il malware, e per farla bisognava passare dal dossier di ogni attaccante, senza sapere poi com'era finita.

**Obiettivo:** una coda sola di indirizzi, un gesto per segnalarli, una risposta alla domanda "è servito?".

**Non obiettivi:** aprire gli indirizzi, inviare segnalazioni o mail in automatico, dimostrare che il merito è nostro.

## Approcci

1. **Coda di indirizzi con seguito** (scelto dall'operatore).
2. Tenere il bollettino e aggiungere un pulsante. Due mestieri nella stessa pagina: resta complicata.
3. Lasciare tutto nel dossier. Lo stesso indirizzo compare in molti dossier e l'esito non si vede.

## Regole

- **Uno stato solo per indirizzo**, calcolato dal server (`urlNote.state`): `new`, `wait`, `known`, `unsure` aspettano l'operatore; `sent`, `up`, `down`, `unknown` sono segnalati; `old`, `gone`, `covered`, `skip` restano fuori dalla coda.
- **URLhaus viene interrogato subito prima di ogni invio**, anche dal dossier (`sendURLs`). Già in elenco: niente duplicato. Nessuna risposta: niente invio.
- **48 ore:** si può inviare solo ciò che un attaccante ha usato da poco. La data è quella del log, non quella del riavvio.
- **`larted`:** se URLhaus dice che il provider è già stato avvisato, l'indirizzo non chiede nulla.
- **"Offline dopo la segnalazione"** conta solo gli indirizzi segnalati dall'operatore e visti funzionare dopo. Un indizio, non una prova.
- **Controllo automatico** spento all'inizio, 30 domande al giorno: prima gli indirizzi mai controllati, poi una volta al giorno quelli segnalati. Non invia mai.
- **Provider di chi ospita il file**, non dell'attaccante, solo al clic: per un nome serve il DNS, e chi gestisce il nome può accorgersene.
- **"Sito violato" è un'ipotesi** ricavata dalla cartella: il testo per il proprietario lo tratta da vittima.
- Le password nei comandi sono mascherate prima di salvarli, anche sotto codifica.

## Pagina

Quattro numeri, coda, bersaglio, tempi. Con meno di cinque segnalazioni i tempi sono un elenco, poi un grafico. Le barre delle attese si fermano al 90% e si riempiono solo con la risposta. *Decrypt* rallenta apposta gli strati veri, solo la prima volta e mai con le animazioni ridotte.

Tolti: *Worth a look*, *Malware servers*, *Small stuff*, i nomi dati a mano, il confronto e il banco di decodifica. Gli attacchi già con un nome restano in fondo, chiusi. I traguardi legati ai nomi restano a chi li ha; al loro posto ce ne sono sei sulle segnalazioni.
