#!/usr/bin/env python3
"""
Esempio: legge feed.json e invia a Telegram solo le voci nuove o aggiornate.

Configurazione (variabili d'ambiente):
  FEED_URL          es. https://<utente>.github.io/<repository>/feed.json
  TELEGRAM_TOKEN    token del bot (da @BotFather)
  TELEGRAM_CHAT_ID  id della chat o del canale

Va eseguito a intervalli (cron, systemd timer o dentro il ciclo del bot).
Le voci già inviate sono salvate in inviati.json (per "guid"): quando una CVE
guadagna un criterio (es. entra nel KEV) il guid cambia e la voce viene
inviata di nuovo come AGGIORNAMENTO.
"""
import html
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path

FEED_URL = os.environ["FEED_URL"]
TOKEN = os.environ["TELEGRAM_TOKEN"]
CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]
SENT_FILE = Path(os.environ.get("SENT_FILE", "inviati.json"))


def get_json(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.load(r)


def send(text):
    data = urllib.parse.urlencode({
        "chat_id": CHAT_ID, "text": text, "parse_mode": "HTML",
        "disable_web_page_preview": "true",
    }).encode()
    urllib.request.urlopen(f"https://api.telegram.org/bot{TOKEN}/sendMessage", data, timeout=30)


def format_message(v):
    righe = [f"<b>{html.escape(v['titolo'])}</b>", ""]
    righe += [f"• {html.escape(m)}" for m in v["motivi"]]
    if v.get("descrizione"):
        righe += ["", html.escape(v["descrizione"][:600])]
    righe += ["", v["riferimenti"][0]]
    return "\n".join(righe)


def main():
    feed = get_json(FEED_URL)
    first_time = not SENT_FILE.exists()
    sent = set(json.loads(SENT_FILE.read_text())) if not first_time else set()
    # dalla più vecchia alla più recente
    for v in reversed(feed["voci"]):
        if v["guid"] in sent:
            continue
        if not first_time:  # al primo avvio segna tutto come già visto, senza inviare
            send(format_message(v))
        sent.add(v["guid"])
    SENT_FILE.write_text(json.dumps(sorted(sent)))


if __name__ == "__main__":
    main()
