# Report settimanale delle trappole — design

Data: 2026-12-14 · Stato: in attesa di approvazione

## Perché

Le trappole di atlas-ice devono evolvere insieme agli attaccanti. Oggi i dati ci sono (schede, famiglie, dossier, log), ma sparsi e di breve durata: i log restano 14 giorni, le schede sono al massimo 300. Serve un riassunto settimanale stabile che dica **quali trappole funzionano, dove vengono scoperte e cosa cercano gli attaccanti che oggi nessuna esca offre**. Da quei report Claude ricava lezioni e Beacon le conserva come memoria, così ogni aggiornamento del progetto parte da quanto osservato sul campo.

## Obiettivi

- Il brain produce ogni lunedì, da solo, il report della settimana ISO appena chiusa, in Markdown.
- La dashboard (solo area privata) elenca i report, li mostra, li fa scaricare e genera al volo quello della settimana in corso.
- Un token di sola lettura permette di scaricare i report senza la password della dashboard.
- Sul Mac un'attività programmata scarica il report il lunedì, lo analizza e aggiorna le lezioni; la sessione diventa la traccia da cui Beacon distilla le memorie, con approvazione dell'utente.

## Non obiettivi

- Proteggere i server reali (Plesk, WordPress, SSH vero): il report guarda solo alle trappole.
- Vedere le porte scansionate dove non c'è nessuna esca: atlas-ice non le osserva (servirebbero i log del firewall). Rimandato.
- Inviare il report per email o altrove.
- Distillare memorie in automatico senza conferma: Beacon chiede sempre l'approvazione.

## Anti-obiettivi

- Il report o il token non devono mai essere raggiungibili dalla pagina pubblica.
- Niente IP, password o chiavi negli artefatti che lasciano il server per finire in `LEZIONI.md` o nelle memorie Beacon: lì vanno solo schemi e tendenze.
- Il report non deve far crescere `state.json`: l'accumulo settimanale ha un file suo, con limiti.

## Vincoli

- Repo pubblico: nessun dato raccolto nel repo; i report vivono solo sul server e nella cartella privata sul Mac.
- Brain in Go, nessuna nuova dipendenza; servizi systemd già blindati (scrittura solo in `/var/lib/atlas-ice`).
- `/api/report` è già usato dal pulsante AbuseIPDB: i nuovi endpoint si chiamano `/api/weekly…`.
- Il brain può riavviarsi a metà settimana: l'accumulo va salvato su disco.

## Approcci considerati

| | Approccio | Pro | Contro |
|---|---|---|---|
| **A (scelto)** | Il brain genera il report; pulsante in dashboard; download automatico con token | Dati completi e coerenti settimana dopo settimana; utile a chiunque installi atlas-ice | Più codice nel prodotto pubblico |
| B | Script sul Mac che legge stato e log via SSH | Il prodotto non cambia | Serve SSH; si rompe quando cambia lo stato interno |
| C | Claude legge i log grezzi via SSH ogni settimana | Zero codice | Lento, costoso, confronti tra settimane poco affidabili |

L'utente ha scelto A, con generazione automatica e accesso dalla dashboard.

## Design

### 1. Accumulo settimanale (brain)

Nuovo file `/var/lib/atlas-ice/week.json`, aggiornato dagli stessi punti che oggi aggiornano schede e contatori (eventi tarpit, shell, esche). Contiene, per la settimana ISO in corso (UTC):

- totali: connessioni, IP unici, paesi, tempo sprecato, ban, sessioni shell;
- per esca: richieste, IP unici, azioni per IP (profondità), ban causati, tempo trattenuto dove ha senso (tarpit, wp, maze, ollama, docker pull);
- shell AI: durata e numero di comandi per sessione, **ultimo comando prima della disconnessione** (conteggio), comandi normalizzati (conteggio, massimo 2000 voci);
- download e payload: host degli URL scaricati, immagini Docker, payload Redis, prompt Ollama (campioni, massimo 50 per tipo);
- attaccanti AI: check-in degli agenti, passi del token burner, uso della chiave AI esca, rilevamenti "AI alla tastiera";
- famiglie: nuove e tornate nella settimana;
- **richieste senza esca**: percorsi HTTP richiesti alle esche che oggi rispondono 404 (conteggio, massimo 500 voci).

Inoltre `seen.json` tiene gli impronte (hash) di comandi, percorsi, host e immagini già visti nelle settimane precedenti (massimo 20 000 voci, si scartano le più vecchie), per marcare le **novità**.

Il salvataggio segue il ritmo di `state.json`. Al cambio di settimana il brain scrive il report, unisce le voci in `seen.json` e azzera l'accumulo.

### 2. Registrare le richieste senza esca (lures)

Oggi il ramo `default` del servizio HTTP delle esche risponde `http.NotFound` senza scrivere nulla. Va aggiunto un evento `miss/path` (percorso tagliato a 120 caratteri, senza query string) nel log delle esche, che il brain conta nell'accumulo. Nessun ban e nessun evento nel feed: solo statistica.

### 3. Il report

File `/var/lib/atlas-ice/reports/AAAA-Wnn.md` (ne restano 26, i più vecchi si cancellano). Sezioni, ognuna con il confronto sulla settimana precedente quando c'è:

1. **Sintesi** — i totali in una tabella, con variazione percentuale.
2. **Esche** — una riga per esca: richieste, IP, profondità, ban, tempo trattenuto; esche a zero in evidenza.
3. **Shell AI** — durata mediana, comandi per sessione, i 15 ultimi comandi prima dell'abbandono più frequenti, i 20 comandi più usati, i comandi nuovi.
4. **Cosa cercano e non trovano** — i 30 percorsi senza esca più richiesti, con i nuovi segnati.
5. **Payload e download** — host, immagini Docker, payload Redis, campioni di prompt; nuovi segnati.
6. **Attaccanti AI** — contatori e campioni.
7. **Famiglie** — nuove, tornate, la più grande.
8. **Novità della settimana** — elenco unico di tutto ciò che è comparso per la prima volta.

In testa: nome del nodo, versione, intervallo di date. Gli IP compaiono solo dove servono (famiglie, campioni), perché il report resta privato.

### 4. Endpoint

| Metodo e percorso | Accesso | Cosa fa |
|---|---|---|
| `GET /api/weekly` | password o token | elenco dei report (id, date, dimensione) |
| `GET /api/weekly/AAAA-Wnn.md` | password o token | il report, `text/markdown` |
| `GET /api/weekly/latest.md` | password o token | l'ultimo report chiuso |
| `POST /api/weekly/now` | solo password | genera la settimana in corso, senza azzerare nulla |

Nessuna rotta `/public/…`.

### 5. Token di sola lettura

`REPORT_TOKEN` in `/etc/atlas-ice/secrets.env`. Nuovo comando `sudo atlas-ice report-token` che lo crea (32 byte casuali, esadecimale) o lo rigenera e lo stampa, poi riavvia il brain. Il token vale solo per i `GET /api/weekly…` (intestazione `Authorization: Bearer …`), confrontato a tempo costante. Senza token configurato, l'accesso con token è spento.

Per il server di Plesk la dashboard passa già da nginx sul dominio scelto: gli stessi percorsi funzionano su `https://<dominio>/atlas-ice/api/weekly…`.

### 6. Pannello "Report" nella dashboard

Nell'area privata, accanto a dossier e famiglie: elenco delle settimane, clic per leggere il report (Markdown reso come testo monospazio nello stile terminale della dashboard), pulsanti **Scarica .md** e **Genera ora**. In modalità demo mostra un report d'esempio.

### 7. CLI

`sudo atlas-ice report` stampa l'ultimo report; `sudo atlas-ice report now` genera la settimana in corso; `sudo atlas-ice report-token` come sopra.

### 8. Sul Mac (fuori dal repo)

- Cartella privata `/Volumes/Samsung X5/Progetti/atlas-ice-intel/` con `reports/`, `LEZIONI.md` e un README breve.
- Token in `~/.config/atlas-ice-intel/token` (permessi 600), creato dall'utente; URL del nodo in `~/.config/atlas-ice-intel/url`.
- Un'attività programmata di Claude ogni lunedì alle 9: scarica `latest.md` con `curl`, lo salva in `reports/`, lo confronta con le settimane precedenti e aggiorna `LEZIONI.md` (cosa funziona, cosa viene scoperto, trappole da costruire, idee prioritarie), senza IP né credenziali. Poi avvisa l'utente.
- L'utente apre la notifica e Beacon distilla la sessione: ogni lezione diventa memoria solo dopo la sua conferma. All'inizio di ogni lavoro su atlas-ice si richiamano quelle memorie.

## Scelte fatte da Claude (da verificare)

- **Lingua**: il report è in inglese come il resto del prodotto pubblico; `LEZIONI.md` e le memorie sono in italiano.
- **Più server**: il file `url` sul Mac accetta un nodo per riga; l'attività scarica il report di ognuno e le lezioni indicano il nodo.
- **Lunedì saltati**: se il Mac era spento, al giro successivo l'attività legge `GET /api/weekly` e scarica tutti i report che mancano in `reports/`.
- **Settimana**: settimana ISO in UTC, chiusa il lunedì alle 00:00 UTC.

## Lasciato a chi costruisce

- Struttura interna di `week.json` e `seen.json` e normalizzazione dei comandi (per esempio togliere IP e numeri lunghi prima dell'hash).
- Formato preciso delle tabelle Markdown.
- Dove agganciare l'accumulo nei gestori esistenti di tarpit, shell ed esche.
- Test: unità per l'accumulo, il cambio di settimana, la rotazione dei report e il controllo del token.
- Aggiornare il README (sezione report, comando, variabile `REPORT_TOKEN`).
