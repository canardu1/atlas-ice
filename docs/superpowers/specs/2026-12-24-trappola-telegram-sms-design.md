# Trappola Telegram e SMS

Data: 24 dicembre 2026. Stato: costruita e provata in locale.

## Perché

Tra il 14 e il 23 dicembre 2026 lo stesso programma automatico è entrato 12 volte nella finta shell, da 11 indirizzi.
Scrive sempre gli stessi 9 comandi in circa 15 secondi e se ne va:

```
/ip cloud print
ifconfig
uname -a
cat /proc/cpuinfo
ps | grep '[Mm]iner'
ps -ef | grep '[Mm]iner'
ls -la ~/.local/share/TelegramDesktop/tdata /home/*/.local/share/TelegramDesktop/tdata /dev/ttyGSM* /dev/ttyUSB-mod* /var/spool/sms/* /var/log/smsd.log /etc/smsd.conf* /usr/bin/qmuxd /var/qmux_connect_socket /etc/config/simman /dev/modem* /var/config/sms/*
locate D877F783D5D3EF8Cs
echo Hi | cat -n
```

Cerca account Telegram già aperti e macchine che ricevono SMS. La domanda è: se li trova, che cosa fa dopo?

## Obiettivi

- Fargli trovare tutti e due i bottini e registrare il passo successivo.
- Distinguere chi guarda da chi prende.
- Riconoscere questo programma per nome quando torna da altri indirizzi.

Fuori portata: nessun contatto con Telegram, con gli attaccanti o con reti telefoniche; nessun account, numero o persona
reale; nessun avviso se i file vengono aperti altrove; nessuna modifica al server vero; nessun ritardo finto sui comandi.

## Strade considerate

- **A**, solo `tdata`: metà delle domande del bot restano senza risposta.
- **B**, `tdata` e SMS: scelta.
- **C**, B più un'esportazione delle chat: solo se qualcuno torna a prendere i file.

## Che cosa trova il ladro

`backup-office` manda per SMS l'esito del backup, con una chiavetta GSM e `smsd`. L'utente `accounting` ha usato
Telegram Desktop da remoto.

- `/home/accounting/.local/share/TelegramDesktop/tdata` (`scripts/telegram_tdata.py`): nomi, dimensioni, intestazioni e
  MD5 come li scrive Telegram Desktop 5.12.3. Quello che dovrebbe essere cifrato è rumore, ricavato dai segreti
  dell'installazione: sembra protetto da un codice locale che nessuno potrà mai trovare. Resta uguale dopo un
  aggiornamento ed è diverso su ogni server.
- `/dev/ttyGSM0`, `/etc/smsd.conf`, `/var/log/smsd.log`, `/var/spool/sms/` (`fakefs_sms.go`, patch 0021): un messaggio
  per notte e un codice scaduto a settimana, di servizi inventati. Le date seguono il giorno corrente, così la trappola
  non invecchia; la notte già vista resta uguale. Solo numeri riservati alla finzione (`07700 900xxx`).
- `ls`, `find`, `locate`, `cat`, `stat`, `file`, `md5sum`, `tar`, `base64` e `scp` (protocollo classico) concordano.
  `scp` moderno passa da SFTP, che la finta shell non offre: come prima, non funziona.

## Dashboard

- Tessera **Telegram and SMS**: contatti per chi guarda, prese per chi legge o copia.
- Specie **Session Thief** (rara), solo per chi legge o copia. Chi fa soltanto `ls` resta Recon Drone.
- Programmi noti (`brain/tools.go`): il nome **Telegram & SIM Scout** viene dato con almeno tre dei suoi comandi
  tipici, in qualsiasi ordine. Compare nel feed, nella scheda e come tratto delle famiglie.

## Due correzioni alla shell

1. Dopo un accesso riuscito, lo stesso indirizzo entrava con qualsiasi password. Ora entra solo con quelle che ha già
   usato con successo, finché resta un'ora senza farsi vedere.
2. `ls` su file mancanti rispondeva con il vuoto. Ora dà gli errori di `ls`, nell'ordine giusto.

Trovata durante la prova: dopo `| head` e `| tail` mancava l'a capo prima del comando seguente.

## Misura

Dopo due settimane: il bot ha scritto almeno un comando in più dopo aver trovato i file, o qualcuno è tornato a
prenderli? Se no, la trappola resta ma non si passa alla strada C.

Rischi: è troppo bello per essere vero (lo trova solo chi cerca); il formato non convince uno strumento (si perde solo
l'esca).
