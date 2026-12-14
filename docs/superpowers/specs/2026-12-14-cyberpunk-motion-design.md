# Animazioni da console cyberpunk — design breve

Data: 2026-12-14 · Branch: `feat/cyberpunk-motion` · Rilascio previsto: v1.9.0

## Perché

L'utente vuole che la dashboard (privata e pubblica) sembri una console cyberpunk: animazioni nei nodi delle famiglie di botnet, sezioni che compaiono durante lo scorrimento, e ogni altra idea che rafforzi l'atmosfera. Serve sia a lui, che la tiene aperta, sia a chi la guarda sulla pagina pubblica.

## Scelta presa: "viva quando serve"

- **Approcci considerati.**
  - **Sempre viva:** scanline che scorrono, impulsi continui, sfarfallii casuali. Scartata: stanca, consuma CPU e GPU di chi lascia la scheda aperta per ore o incorpora la pagina in un iframe.
  - **Viva quando serve:** scelta dall'utente.
  - **Libreria di animazione esterna** (per esempio GSAP). Scartata: la pagina è un file unico con three.js da CDN; CSS, Web Animations e un IntersectionObserver bastano.
- **Ritmo.** Movimento forte quando una sezione entra nello schermo o arriva un evento; a riposo solo movimenti lenti e rari.

## Cosa si vede

1. **Avvio.** La sequenza di boot esistente (una volta per sessione) resta. Aggiunge una riga `> linking botnet nodes … [ OK ]` e, mentre sfuma, una griglia al neon che si accende e svanisce dietro la pagina.
2. **Comparse.** Ogni sezione (`.wrap` di primo livello, hero escluso) entra la prima volta che è visibile:
   - il bordo si disegna dagli angoli;
   - il titolo `h2` si "decifra" passando per caratteri casuali (circa 400 ms) fino al testo vero;
   - il contenuto sale in dissolvenza.
   
   Una volta sola per sezione e per caricamento. Le sezioni già in vista al caricamento entrano subito, in sequenza.
3. **Famiglie.**
   - **Costruzione.** Quando una card entra, il grafo si costruisce: esagono, poi rombi dei tratti, poi membri uno dopo l'altro con le linee che si allungano dal tratto al membro.
   - **A riposo.** Ogni pochi secondi un impulso luminoso corre dal centro, attraverso un tratto, fino a un membro a caso. Solo nelle card visibili.
   - **Al passaggio del mouse** su un membro si illuminano lui, la sua linea e il suo tratto; il resto si attenua.
4. **Numeri e barre.**
   - Le barre (paesi, fasi, progressi, sfide) si riempiono da zero quando entrano nello schermo.
   - I numeri grandi del hero fanno un breve glitch cromatico quando il valore cambia; si somma al conteggio animato che c'è già.
5. **Atmosfera.**
   - Le scanline restano ferme. Ogni circa 9 s una sottile banda luminosa attraversa lo schermo dall'alto in basso; si muove con `transform`, così non ridisegna la pagina.
   - Le card hanno angoli che si accendono al passaggio del mouse.
   - I titoli hanno un leggero bagliore al neon.
6. **Eventi.**
   - **Ban** (fase 3): un'onda rossa sottile attraversa la pagina, al massimo una ogni 10 s. Il glitch forte e l'allarme sonoro restano sbloccabili nel gioco, come oggi.
   - **Boss:** quando arriva il suo toast, glitch forte di mezzo secondo su tutta la pagina, sempre.

## Vincoli

- Tutto in `brain/public/index.html`, senza librerie nuove né passaggi di compilazione.
- "Riduci movimento" (`STILL` e la regola CSS globale): nessuna di queste animazioni; tutto appare già nello stato finale.
- A riposo si animano solo `transform` e `opacity`. Gli impulsi delle famiglie si fermano fuori dallo schermo e con la scheda nascosta.
- Nessun dato nuovo dal server: è solo presentazione, privata e pubblica uguali.
- Il testo resta leggibile e selezionabile; il "decifra" alla fine lascia il titolo vero, mentre gli screen reader leggono sempre il testo vero (`aria-label`).
- La demo (pagina aperta da sola) mostra tutto.

## Lasciato al costruttore

Durate e curve esatte, colori dei bagliori entro la palette esistente, frequenza precisa degli impulsi (tra 2 e 5 s).
