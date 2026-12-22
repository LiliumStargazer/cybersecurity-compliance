# Monitoraggio normativo

Il workflow [Monitoraggio normativo](../.github/workflows/regulatory-monitor.yml) controlla le fonti pubbliche ogni lunedì alle 08:15 (Europe/Rome). È possibile eseguirlo manualmente da **Actions → Monitoraggio normativo → Run workflow → main**. Si avvia anche quando cambia il codice del monitor su main.

## Fonti

| Ambito | Fonte | Cosa rileva |
| --- | --- | --- |
| NIS2 UE | [CELLAR / EUR-Lex](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/ita) | CELEX collegati, modifiche, rettifiche, consolidamenti, atti di attuazione registrati nei metadati |
| NIS2 revisione | [COM(2026) 13 – 2026/0012/COD](https://eur-lex.europa.eu/procedure/EN/2026_12) | Relazioni della proposta registrate in CELLAR |
| NIS2 Italia | [Normattiva Open Data](https://dati.normattiva.it/Il-progetto) | Aggiornamenti del D.Lgs. 138/2024 (codice 24G00155) |
| NIS2 ACN | [Specifiche di base](https://www.acn.gov.it/portale/nis/modalita-specifiche-base), [FAQ](https://www.acn.gov.it/portale/faq/nis/misure-di-sicurezza-e-notifica-di-incidenti) | Variazioni di testo e link a documenti nelle pagine renderizzate |
| CRA | [Reg. UE 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/ita) | Metadati CELLAR |
| Macchine | [Reg. UE 2023/1230](https://eur-lex.europa.eu/eli/reg/2023/1230/oj/ita) | Metadati CELLAR |

## Funzionamento

1. Il runner esegue i test unitari senza rete.
2. Recupera l'ultimo artifact di stato disponibile sul branch main.
3. Il monitor interroga CELLAR (SPARQL), l'API di Normattiva degli atti aggiornati e le due pagine ACN con Chrome headless.
4. Alla prima acquisizione valida di ciascuna fonte memorizza una baseline senza creare issue; in seguito apre una issue per ogni fonte variata. I marker di deduplicazione sono controllati anche nelle issue chiuse.
5. Salva lo stato in un artifact (90 giorni); non modifica i documenti normativi e non richiede token personali, secrets o account RSS.

Un errore presso una fonte non sovrascrive la relativa baseline. Il workflow segnala l'errore nei log e termina con esito negativo anche se le altre fonti sono state controllate. Controllare periodicamente la scheda Actions e abilitare le notifiche dei workflow falliti.

## Limiti

- Monitor tecnico, non parere legale. Le relazioni CELLAR dipendono dai metadati indicizzati e non includono ogni notizia o modifica del procedimento. Per una copertura più ampia, configurare anche gli [avvisi EUR-Lex](https://eur-lex.europa.eu/content/help/my-eurlex/my-rss-feeds.html?locale=it).
- Le pagine ACN possono cambiare struttura o bloccare client automatizzati: una variazione del sito non equivale necessariamente a una novità normativa. Un PDF sostituito dietro un URL invariato senza modifica del testo della pagina potrebbe non essere rilevato.
- Se gli artifact scadono o vengono cancellati, viene inizializzata una nuova baseline. Un repository pubblico inattivo per 60 giorni può avere la schedulazione disabilitata da GitHub.
- La prima esecuzione non segnala cambiamenti anteriori alla baseline. Normattiva controlla inizialmente gli ultimi 14 giorni e successivamente riparte dall'ultima scansione riuscita con un giorno di sovrapposizione.

## Riferimenti tecnici

- [CELLAR SPARQL](https://op.europa.eu/en/web/webtools/linked-data-and-sparql-test-linda)
- [Specifiche API Normattiva](https://dati.normattiva.it/assets/come_fare_per/API_Normattiva_OpenData.pdf), sezione 1.3.9
- [GitHub Actions – eventi schedulati](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
- [Gestione artifact](https://docs.github.com/en/actions/tutorials/store-and-share-data)
