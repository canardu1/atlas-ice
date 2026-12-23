# Perimeter deck: la sicurezza dei sistemi veri — design breve

Data: 2026-12-23 · Branch: `feat/perimeter-deck` · Stato: approvato in conversazione

## Perché

Le trappole dicono chi attacca. Nessuna pagina dice se i sistemi veri sono al sicuro: la vera porta SSH, i blocchi, l'antivirus, gli aggiornamenti. Qui conta quello che **è riuscito a passare**, più dei tentativi.

## Approcci

- **Raccoglitore separato (scelto).** Un timer avvia ogni minuto `scripts/perimeter.py` come root, in sola lettura; lascia al brain un riassunto. Il brain, che è esposto, non riceve permessi in più.
- **Dare al brain accesso ai log.** Più semplice, ma chi bucasse il pannello leggerebbe i log veri.
- **Wazuh o simili.** Completo, ma pesante e con un'altra grafica.

## Cosa si vede

Pagina `/perimeter`: Real door (SSH vero, per ora), Shield wall (blocchi per servizio), Crossover (chi ha toccato trappole e servizi veri), Antivirus, Patch level, Tripwire (cambiamenti). In alto una riga di stato.

## Regole

- **Solo privata**, nessuna rotta sotto `/public/`.
- **Solo lettura.** Nessun ban, nessuna modifica, nessuna connessione verso l'esterno (l'unità systemd permette solo localhost).
- **Il riassunto sta in `/var/lib/atlas-ice-perimeter`, di root.** Il brain lo legge ma non può cambiarlo: chi bucasse il pannello non può spegnere un allarme. Per questo il "visto, sono stato io" si dà solo da terminale: `sudo atlas-ice perimeter ok`.
- **Niente nomi dei siti ospitati** nel riassunto: solo conteggi. I dettagli (quale certificato, quale crontab) li mostra `sudo atlas-ice perimeter`.
- **Accessi riusciti.** Chiave mai vista, o password mai usata prima da quell'utente: rosso. Chiave nota da una rete nuova (/16, o /48 in IPv6): ambra. Gli indirizzi di casa cambiano spesso: il rosso ogni volta insegnerebbe a ignorarlo. Al primo avvio si imparano gli accessi degli ultimi 7 giorni, che la pagina mostra tutti.
- **Tripwire.** Rosso per chiavi e utenti amministratori e per `ld.so.preload`; ambra per il resto. Un cambiamento conta solo se c'è ancora al giro successivo, così un riavvio o un aggiornamento non fa scattare nulla. I file e le porte di ATLAS//ICE sono esclusi solo se identici a quelli installati o se il processo sta nel suo cgroup.
- **Rosso resta fino al visto; ambra esce dalla riga di stato dopo 24 ore** e resta nell'elenco.
- **Una protezione che manca lo dice**, non mostra zero. Se il raccoglitore tace da 5 minuti, la pagina è rossa.
- **I ban delle trappole non contano** nello Shield wall.
- **Certificati autofirmati:** contati a parte, senza allarme: non danno fiducia nemmeno da validi.

## Limiti

- Chi diventa root può falsare anche questo monitor: serve ad accorgersi presto, non è una garanzia.
- Gli accessi al pannello Plesk entrano solo tramite i ban di fail2ban.
