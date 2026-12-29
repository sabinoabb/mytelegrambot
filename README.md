# Early Warning – feed CVE, incidenti e target DDoS

Questo repository pubblica tre elenchi, letti dal bot Telegram:

- **CVE** (`feed.json` e `feed.xml`), descritte qui sotto;
- **incidenti riportati dalla stampa** (`incidenti.json`), vedi [Feed incidenti](#feed-incidenti-incidentijson);
- **target DDoS di NoName057(16)** (`target_ddos.json`), vedi [Target DDoS](#target-ddos-target_ddosjson).

## Feed CVE

Feed RSS e JSON, aggiornato in media ogni ora, con le vulnerabilità che soddisfano **almeno uno** di questi criteri:

| Criterio | Fonte |
|---|---|
| **CVSS ≥ 9.0** (v3.1 o v4.0, dato dal CNA o da CISA-ADP) | [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) |
| **PoC pubblica** su GitHub | [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) |
| **Presente nel CISA KEV** (sfruttamento attivo) | [cisagov/kev-data](https://github.com/cisagov/kev-data) (mirror ufficiale CISA) |

Ogni voce indica il **motivo** per cui è nel feed. Se una CVE già pubblicata guadagna un nuovo criterio (per esempio entra nel KEV o compare una PoC), la voce viene aggiornata e ripubblicata con il prefisso `AGGIORNAMENTO:`, così il bot la notifica di nuovo.

Il tutto gira gratis su GitHub: **GitHub Actions** esegue lo script in media ogni ora e **GitHub Pages** pubblica i file.

```
cve_feed.py                          lo script (solo Python standard, nessun pacchetto da installare)
.github/workflows/aggiorna-feed.yml  il "timer" che lo esegue in media ogni ora
incidenti_feed.py                    lo script del feed incidenti (docs/incidenti.json)
ddos_feed.py                         lo script dell'elenco dei target DDoS (docs/target_ddos.json)
docs/                                cartella pubblicata: feed.xml, feed.json, incidenti.json, target_ddos.json, index.html
esempi/bot_telegram.py               esempio di bot che legge il feed
```

---

## Installazione passo per passo

Servono solo un account GitHub e il browser. Tempo: circa 10 minuti.

### 1. Crea il repository

1. Accedi a <https://github.com> e clicca **+** (in alto a destra) → **New repository**.
2. **Repository name**: `cve-feed` (o un altro nome a scelta).
3. Seleziona **Public** (GitHub Pages gratuito richiede un repository pubblico).
4. Spunta **Add a README file** e clicca **Create repository**.

### 2. Carica i file

1. Nel repository clicca **Add file** → **Upload files**.
2. Trascina nella pagina `cve_feed.py`, `incidenti_feed.py`, `ddos_feed.py`, `README.md` e le cartelle `docs` ed `esempi`.
3. Clicca **Commit changes**.

La cartella `.github` è nascosta e spesso il caricamento la ignora. Creala a mano:

1. **Add file** → **Create new file**.
2. Come nome scrivi esattamente: `.github/workflows/aggiorna-feed.yml` (le `/` creano le cartelle).
3. Incolla il contenuto del file `aggiorna-feed.yml` e clicca **Commit changes**.

### 3. Permetti al workflow di salvare il feed

1. **Settings** → **Actions** → **General**.
2. In fondo, sotto **Workflow permissions**, seleziona **Read and write permissions** e clicca **Save**.

### 4. Avvia il primo aggiornamento

1. Apri il tab **Actions**. Se compare un pulsante verde tipo *"I understand my workflows, go ahead and enable them"*, cliccalo.
2. A sinistra seleziona **Aggiorna feed CVE** → **Run workflow** → **Run workflow**.
3. Dopo 1–2 minuti l'esecuzione diventa verde ✅ e nella cartella `docs` compaiono `feed.xml`, `feed.json`, `state.json`, `incidenti.json` e `target_ddos.json`.

Da qui in poi parte da solo. Il timer è impostato ogni 30 minuti, ma GitHub ritarda le esecuzioni: in media il feed si aggiorna ogni ora.

### 5. Pubblica con GitHub Pages

1. **Settings** → **Pages**.
2. **Source**: *Deploy from a branch*. **Branch**: `main`, cartella **`/docs`**. Clicca **Save**.
3. Dopo qualche minuto il feed è online a questi indirizzi (sostituisci `<utente>` e `<repository>`):

```
https://<utente>.github.io/<repository>/feed.xml    (RSS)
https://<utente>.github.io/<repository>/feed.json   (JSON)
https://<utente>.github.io/<repository>/incidenti.json
https://<utente>.github.io/<repository>/target_ddos.json
```

---

## Collegare il bot

### Se il bot legge già un feed RSS (come quello di ransomware.live)

Basta aggiungere l'indirizzo `.../feed.xml`. Ogni `<item>` ha:

- `title`: `CVE-AAAA-NNNN - Vendor Prodotto [CVSS 9.8 | KEV | PoC]`
- `guid`: `CVE-AAAA-NNNN#cvss+kev` → **cambia quando si aggiunge un criterio**, quindi un bot che evita i duplicati in base al `guid` (o al link + titolo) notifica anche gli aggiornamenti
- `category`: un elemento per criterio (`CVSS`, `KEV`, `PoC`)
- `description`: motivo, vettore CVSS, descrizione, link alle PoC e riferimenti (HTML)

### Se preferisci il JSON

`feed.json` contiene la lista `voci`, dalla più recente. Campi principali di ogni voce:

| Campo | Contenuto |
|---|---|
| `cve` | identificativo |
| `guid` | chiave per evitare doppioni (cambia se si aggiunge un criterio) |
| `titolo` | titolo pronto da inviare |
| `criteri` | lista tra `cvss`, `kev`, `poc` |
| `motivi` | frasi in italiano che spiegano perché la voce è nel feed |
| `evento` | `nuova` oppure `aggiornamento` |
| `cvss` | `punteggio`, `versione`, `vettore`, `severity`, `fonte` |
| `kev` | dati CISA KEV (`dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, …) |
| `poc` | fino a 5 repository (`url`, `descrizione`, `stelle`) |
| `vendor`, `prodotto`, `cwe`, `descrizione`, `pubblicata` | dal record CVE |
| `riferimenti` | CVE.org, NVD, catalogo KEV, indice PoC |
| `aggiornato`, `primo_inserimento`, `storico` | date in UTC e cronologia dei cambi |

Esempio di voce:

```json
{
 "cve": "CVE-2026-86934",
 "guid": "CVE-2026-86934#cvss+kev",
 "titolo": "AGGIORNAMENTO: CVE-2026-86934 - Claris FileMaker Server [CVSS 9.1 | KEV]",
 "criteri": ["cvss", "kev"],
 "motivi": ["CVSS 3.1 9.1 (>= 9.0, fonte CISA-ADP)", "Presente nel CISA KEV dal 2026-12-16"],
 "evento": "aggiornamento",
 "cvss": {"punteggio": 9.1, "versione": "3.1", "vettore": "CVSS:3.1/...", "severity": "CRITICAL", "fonte": "CISA-ADP"},
 "riferimenti": ["https://www.cve.org/CVERecord?id=CVE-2026-86934", "..."]
}
```

### Esempio pronto: `esempi/bot_telegram.py`

Legge `feed.json`, invia su Telegram solo le voci non ancora inviate e ricorda quelle inviate in `inviati.json`. Al primo avvio segna tutto come già visto senza inviare nulla (per non riempire la chat).

```bash
export FEED_URL="https://<utente>.github.io/<repository>/feed.json"
export TELEGRAM_TOKEN="123456:ABC..."
export TELEGRAM_CHAT_ID="-100123456789"
python3 esempi/bot_telegram.py
```

Va eseguito a intervalli, per esempio ogni 15 minuti con cron:

```
*/15 * * * * cd /percorso/bot && /usr/bin/python3 bot_telegram.py
```

Il messaggio su Telegram appare così:

```
CVE-2026-86934 - Claris FileMaker Server [CVSS 9.1 | KEV]

• CVSS 3.1 9.1 (>= 9.0, fonte CISA-ADP)
• Presente nel CISA KEV dal 2026-12-16

An authorization bypass vulnerability in the FileMaker Server ...

https://www.cve.org/CVERecord?id=CVE-2026-86934
```

---

## Impostazioni

Si cambiano aggiungendo righe sotto `env:` nel passo **Genera il feed** del workflow.

| Variabile | Predefinito | Significato |
|---|---|---|
| `FEED_CVSS_MIN` | `9.0` | soglia CVSS |
| `FEED_RETENTION_DAYS` | `60` | giorni dopo i quali una voce esce dal feed |
| `FEED_MAX_ITEMS` | `2000` | voci massime in `feed.json` (circa 3 settimane) |
| `FEED_RSS_ITEMS` | `100` | voci massime in `feed.xml` |
| `FEED_BOOTSTRAP_HOURS` | `24` | al primo avvio: CVE e PoC delle ultime N ore |
| `FEED_KEV_BOOTSTRAP_DAYS` | `7` | al primo avvio: KEV aggiunte negli ultimi N giorni |
| `FEED_RECENT_UPDATE_DAYS` | `30` | un record CVE *aggiornato* entra nel feed solo se pubblicato da meno di N giorni (evita che vecchie CVE ricompaiano per modifiche minori) |

Per ripartire da zero cancella `docs/state.json` e `docs/feed.json`.

---

## Come funziona

A ogni esecuzione lo script:

1. scarica il catalogo KEV e confronta le CVE con quelle già viste (`state.json`);
2. scarica l'indice di PoC-in-GitHub (solo i nomi dei file, non il contenuto) e individua le CVE con una **prima** PoC comparsa dall'ultima esecuzione;
3. legge `deltaLog.json` di cvelistV5 per le CVE pubblicate o aggiornate dall'ultima esecuzione e ne scarica i record;
4. tiene le CVE che soddisfano almeno un criterio; per quelle già nel feed controlla se si è aggiunto un criterio;
5. scrive `feed.xml`, `feed.json` e `state.json` nella cartella `docs`.

Una CVE vecchia entra nel feed solo se viene aggiunta al KEV o se compare la sua prima PoC.

## Target DDoS (`target_ddos.json`)

Lo stesso workflow esegue `ddos_feed.py`, che pubblica i siti dell'ultima lista di target di NoName057(16), presa da [witha.name](https://witha.name/). Il file viene sovrascritto a ogni aggiornamento e contiene solo i nomi dei siti. Un sito in lista è un bersaglio dichiarato: non significa che sia irraggiungibile.

## Feed incidenti (`incidenti.json`)

Lo stesso workflow esegue `incidenti_feed.py`, che raccoglie i titoli di notizie su attacchi e furti di dati, anche senza rivendicazione. Fonti: Google News (ricerche generiche in italiano e in inglese), Cybersecurity360, Security Affairs, BleepingComputer, DataBreaches.net, The Record ed elenco "cyberattacks" di ransomware.live.

- Il filtro è a parole chiave sui titoli (`INCIDENTE` ed `ESCLUSO` nello script). Le voci restano nel feed 21 giorni.
- `fonti` indica per ogni fonte se l'ultima lettura è riuscita (`ok`) e quando (`ultima_lettura`).
- Il repository è pubblico: **non inserire qui nomi di clienti o fornitori**. Il confronto con le keyword avviene nel bot.

## Limiti da tenere presenti

- **PoC**: PoC-in-GitHub indicizza in automatico i repository che citano una CVE. Alcuni non sono PoC vere (patch, scanner, note) e alcuni possono essere **malevoli**. Verificarle prima di citarle in un bollettino e non eseguirle mai fuori da un ambiente isolato.
- **CVSS**: viene preso dal record CVE ufficiale (CNA o CISA-ADP), non da NVD. Se il CNA non pubblica un punteggio, la CVE entra solo se arriva il punteggio CISA-ADP o un altro criterio.
- **Descrizioni** in inglese, così come pubblicate nel record CVE.
- **Tempi**: il workflow è impostato ogni 30 minuti, ma GitHub ritarda le esecuzioni programmate: in media il feed si aggiorna ogni ora, con pause fino a circa 3 ore, e Pages può impiegare qualche minuto a pubblicare.
- **Inattività**: GitHub sospende i workflow programmati dei repository pubblici senza attività per 60 giorni. I commit automatici del feed di solito bastano a evitarlo; se succede, nel tab **Actions** compare un pulsante per riattivarlo.

## Risoluzione problemi

| Problema | Soluzione |
|---|---|
| Esecuzione rossa con `Permission denied` o `403` su `git push` | Passo 3: *Read and write permissions* |
| Pages mostra 404 | Controlla il passo 5 (cartella `/docs`) e attendi qualche minuto |
| Il workflow non parte da solo | Tab **Actions**: verifica che il workflow non sia disabilitato |
