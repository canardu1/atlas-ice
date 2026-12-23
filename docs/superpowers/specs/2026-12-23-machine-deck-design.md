# Machine deck: il monitor del server — design breve

Data: 2026-12-23 · Branch: `feat/machine-deck` · Stato: approvato in conversazione

## Perché

All'utente piacciono i grafici di Signal deck e vuole vedere nello stesso stile come sta la macchina. Un server poco carico darebbe righe piatte, quindi il centro della pagina è il confronto tra carico e attacchi: si vede se un'ondata pesa davvero.

## Approcci

- **Letture fatte dal brain (scelto).** `/proc`, i cgroup e `statfs` si leggono già dalla sandbox attuale: niente da installare, nessun permesso in più.
- **Servizio separato.** Più isolato, ma un'altra unità da installare e mantenere.
- **Netdata o simili.** Più completo, ma pesante e con un'altra grafica.

## Cosa si vede

Pagina `/machine`, con la stessa cella LED di Signal deck: Core reactor (core dal vivo), Load vs attacks (CPU sopra, attacchi sotto, 7 giorni per ora), Memory banks, Net flux, Storage (con previsione), Trap vitals (una tessera per servizio). In alto, una riga di stato: tutto bene, oppure l'elenco dei problemi.

## Regole

- **Solo privata.** Nessuna rotta sotto `/public/`: chi attacca vedrebbe quanto sta caricando la macchina.
- **Solo i servizi di ATLAS//ICE.** Il resto del server conta nei totali, senza nomi. Neanche nome host e interfacce di rete escono dall'API.
- **Campione ogni 5 secondi**, 5 minuti dal vivo, storico orario di 7 giorni in `machine.json`.
- **Soglie.** Disco, RAM e CPU (media di 5 minuti): ambra dall'85%, rosso dal 95%. Memoria di un servizio: ambra dall'85% del suo limite, senza contare la cache dei file. Servizio attivato ma senza processi: rosso. Tre riavvii in un'ora: ambra.
- **Previsione del disco** solo con almeno 48 ore di dati; la pendenza viene dai minimi quadrati sulle ore.
- **Disco misurato:** quello che contiene i dati di ATLAS//ICE.

## Fuori

- Avvisi quando cade tutta la macchina: serve un controllo esterno.
- Notifiche, processi singoli, siti e database.
