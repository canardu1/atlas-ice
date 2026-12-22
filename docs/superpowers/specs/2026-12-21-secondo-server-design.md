# Secondo server finto e firewall che ricorda — design

Data: 2026-12-21, aggiornato il 2026-12-22 · Stato: **approvato**, prima parte scritta · Base: v1.21.3

## Perché

Il 19 dicembre una persona, quasi certamente la stessa da tre indirizzi, è entrata nella shell finta. Ha provato a passare al server di backup `10.20.0.12` e ha modificato il firewall per tenersi la macchina. In entrambi i casi la trappola ha risposto male:

- `ssh backup@10.20.0.12` dà sempre "Connection timed out", ma `ping 10.20.0.12` risponde, e con un indirizzo pubblico.
- `iptables -D` e `-I` ristampano il prompt e il comando. Un server vero non stampa nulla.
- Una regola aggiunta non resta: `iptables` lo inventa l'AI ogni volta.
- Il secondo indirizzo, quello autorizzato nel firewall, è arrivato poco dopo e ha trovato una macchina "nuova", senza le modifiche fatte dal primo.

**Obiettivo:** chi crede di aver conquistato il server deve trovare conferme e un posto dove andare, e restare più a lungo.

## Cosa vede l'intruso

```text
root@backup-office:~# iptables -I INPUT 3 -p tcp -s 203.0.113.7/32 --dport 22 -j ACCEPT
root@backup-office:~# iptables -L INPUT -n --line-numbers
...
3    ACCEPT     tcp  --  203.0.113.7          0.0.0.0/0            tcp dpt:22
...
root@backup-office:~# ssh backup@10.20.0.12
Last login: Sun Dec 20 03:00:04 2026 from 10.20.4.15
backup@nas-01:~$ ls /backup
archive  invoices  keys
backup@nas-01:~$ exit
logout
Connection to 10.20.0.12 closed.
root@backup-office:~#
```

`backup` entra **senza password**: gli appunti esca dicono che la copia notturna usa una chiave, e una copia automatica non può digitare una password.

## Limiti fissi

- **Nessuna connessione in uscita.** `ssh` e `ping` sono solo testo generato. Nessun nome viene risolto e nessun indirizzo contattato.
- **Il firewall vero non viene mai toccato.** Le regole sono righe in memoria.
- **Nessun ban automatico per gli indirizzi scritti nelle regole.** Un attaccante potrebbe scriverci quello di un innocente.
- Nessun rallentamento per comando (idea già scartata).
- Tutti i dati finti sono inventati, con email solo su `example.com/.net/.org`.

## Approcci

| Approccio | Pro | Contro |
|---|---|---|
| **A. Seconda macchina dentro la stessa shell** (scelto) | Risposte coerenti, nessun processo o porta in più, tutto in una sessione | I riferimenti alla macchina, oggi globali, vanno legati al singolo host |
| B. Farla recitare all'AI | Poco codice | Risposte incoerenti: è il difetto visto con `iptables` |
| C. Un secondo servizio Beelzebub in locale | Isolamento netto | Un processo in più, log doppi e un collegamento vero da mantenere |

## Parti

### 1. Passaggio da una macchina all'altra

- La sessione tiene una pila di macchine finte: `ssh` ne aggiunge una, `exit` o `logout` la toglie. Sulla prima, `exit` chiude la sessione come oggi.
- Il prompt segue utente, macchina e cartella, con `#` per root. Oggi è fisso su `~$` anche per root e dopo un `cd`: è un indizio che si corregge qui.
- Accessi verso la rete `10.20.0.0/16`:

| Comando | Risposta |
|---|---|
| `ssh backup@10.20.0.12` | entra con la chiave |
| `ssh root@10.20.0.12` | chiede la password; accetta solo quella già presente in `/root/.my.cnf` |
| altri utenti, o l'indirizzo `10.20.0.21` | chiede la password tre volte, poi `Permission denied` |
| altri indirizzi interni | timeout, come oggi |
| `ssh backup@10.20.0.12 'comando'` | esegue quel comando su `nas-01` e torna |

- Le password digitate non appaiono a schermo e finiscono nel log come evento, come per gli altri tentativi di accesso.
- Gli indirizzi esterni continuano ad andare in timeout.
- `ping` risponde con l'indirizzo giusto per le macchine interne che esistono.

### 2. La macchina `nas-01`

- Profilo proprio: Debian 12, 8 core, 32 GB di RAM, nessuna GPU, un volume da 40 TB. `hostname`, `uname`, `nproc`, `free`, `df`, `ps` e `ip` devono concordare.
- In `/backup/archive` si riusa il labirinto di cartelle infinito della v1.18.0, con lo stesso tetto di 1.500 elementi.
- In `/backup/keys` e nella cronologia ci sono gli indizi per `10.20.0.21` ("vault-01"), dove nessuna password funziona.
- **Niente AI su questa macchina.** Un comando non previsto risponde `command not found`. Le istruzioni e la cache dell'AI descrivono `backup-office` e la tradirebbero.
- Da qui `localhost` non porta alle altre trappole: appartengono alla prima macchina.

### 3. Firewall che ricorda

- Regole iniziali, uguali in `-L` e `-S`: loopback, connessioni già aperte, rete interna, porta 22, le porte che `ss` mostra aperte (80, 443, 2375, 8088, 9100), blocco del resto con registrazione nel log. I log finti citano lo stesso firewall e la stessa scheda di rete.
- Comandi: `-L`, `-S`, `-A`, `-I`, `-D` (per numero o per regola), `-R`, `-F`, `-P`, `-C`, con `-n`, `-v`, `--line-numbers`, più `iptables-save`. I comandi riusciti non stampano nulla; gli errori usano il testo vero di `iptables`.
- Massimo 200 regole per macchina.
- **Continuità:** se una regola `ACCEPT` autorizza un indirizzo pubblico, e quell'indirizzo si collega entro 24 ore, trova la stessa macchina con file e regole del primo. Massimo 4 indirizzi collegati per macchina. Chi ha già lavorato sulla propria macchina dopo la regola resta sulla sua; togliere la regola ritira l'autorizzazione.
- Le regole non bloccano davvero gli altri visitatori: ognuno ha già la propria copia della macchina.

### 4. Dashboard

- Comandi e passaggi si vedono nella sessione dal vivo; sulla seconda macchina il prompt mostra `nas-01`.
- Nel dossier: "Authorized in the fake firewall: …", con il collegamento tra i due profili. **Mai sulla pagina pubblica.**
- Due achievement: *Second floor* (qualcuno raggiunge `nas-01`) e *Locked out* (qualcuno chiude la porta 22 agli altri).

### 5. Limiti di tempo e di ban

Due limiti attuali interromperebbero la visita proprio sul più bello:

| Limite | Oggi | Proposta |
|---|---|---|
| Durata massima della sessione SSH | 15 minuti, anche se attiva | 60 minuti; resta la chiusura dopo 15 di inattività |
| Ban a sessione aperta | dopo 30 comandi | sospeso per chi è arrivato su `nas-01`, fino a 200 comandi |

Il ban a fine sessione resta com'è.

## Fuori da questo progetto

- `scp` e `rsync` verso `nas-01`, e i file caricati dagli attaccanti: progetto separato.
- Finto miner, MikroTik e YARN.

## Verifica

- **Passaggio:** entrata, uscita, comando singolo, password giusta e sbagliata, tre tentativi, sessione chiusa a metà password.
- **Coerenza:** nessuna risposta di `nas-01` contiene `backup-office`, GPU o dati della prima macchina, tranne dove è voluto (cronologia e accessi).
- **Firewall:** la sequenza vista il 19 dicembre, ripetuta con indirizzi RFC 5737, dà risposte silenziose e un elenco coerente.
- **Continuità:** il secondo indirizzo trova le modifiche del primo; uno estraneo no; dopo 24 ore nemmeno il secondo.
- **Isolamento:** un test fallisce se `ssh` o `ping` aprono una connessione o avviano un processo.
- **Privacy:** nessun indirizzo nella vista pubblica.
- Test SSH e TELNET anche con `-race`, patch applicate da zero su Beelzebub v3.10.1.

## Consegna

1. **Patch `0018`:** firewall, `ping`, prompt e continuità tra indirizzi. Utile anche da sola. Corregge anche `cat > file <<EOF`, che ristampava il testo invece di creare il file.
2. **Patch `0019`:** passaggio a `nas-01`, più limiti, dossier e achievement nel brain.

Una pull request per ciascuna. Per tornare indietro basta togliere la patch: su disco non cambia il formato di nessun file.
