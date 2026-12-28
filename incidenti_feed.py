#!/usr/bin/env python3
"""
Feed degli incidenti informatici riportati dalla stampa, anche senza rivendicazione.

Fonti:
  - Google News, ricerche generiche in italiano e in inglese (mai nomi di clienti o fornitori)
  - Cybersecurity360, Security Affairs, BleepingComputer, DataBreaches.net, The Record (feed RSS)
  - ransomware.live, elenco "cyberattacks" (solo attacchi non rivendicati:
    quelli rivendicati sono gia nel feed delle vittime letto dal bot)

Dalle notizie tiene solo i titoli che parlano di un attacco o di un furto di dati
(regole a parole chiave, nessuna AI). Scrive docs/incidenti.json.

Questo repository e pubblico: il confronto con le keyword dei clienti avviene
solo nel bot, sul PC. Non aggiungere qui nomi di clienti o fornitori.

Solo libreria standard Python (3.9+).
"""

from __future__ import annotations

import datetime as dt
import email.utils
import hashlib
import html
import json
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from cve_feed import OUT_DIR, USER_AGENT, http_get, iso, load_json, log, now_utc, parse_iso

OUT_FILE = OUT_DIR / "incidenti.json"
RETENTION_DAYS = 21  # copre un'assenza del PC di circa tre settimane
RETENTION = {"Google News (inglese)": 10}  # centinaia di titoli al giorno: il file resta leggero
GOOGLE_MAX = 100  # voci massime restituite da una ricerca
GOOGLE_PAUSE = 3  # secondi tra una ricerca e l'altra: Google blocca le raffiche (errore 429)

GOOGLE_NEWS = "https://news.google.com/rss/search?"
GOOGLE = {  # nome della fonte: (lingua e paese, ricerche)
    "Google News": ("hl=it&gl=IT&ceid=IT:it", (
        '"attacco informatico" OR cyberattacco', '"attacco hacker" OR hackerato',
        '"data breach" OR "violazione dei dati"', '"dati rubati" OR "rubati dati" OR "furto di dati"')),
    "Google News (inglese)": ("hl=en-US&gl=US&ceid=US:en", (
        '"data breach"', 'cyberattack OR "cyber attack"', '"security incident" OR "cyber incident"',
        '"hackers stole" OR "stolen data" OR "data theft"')),
}
RSS = {
    "Cybersecurity360": "https://www.cybersecurity360.it/feed/",
    "Security Affairs": "https://securityaffairs.com/feed",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "DataBreaches.net": "https://databreaches.net/feed/",
    "The Record": "https://therecord.media/feed",
}
CYBERATTACKS = "https://api.ransomware.live/v2/recentcyberattacks"

# Il titolo racconta un incidente
INCIDENTE = re.compile(r"""\b(
    attacc\w+\s+(informatic\w+|hacker|cyber|cibernetic\w+|ransomware|ddos)
  | sotto\s+attacco | attacco\s+(a|ad|al|alla|allo|agli|alle|ai|contro)
  | (cyber|ciber)[\s-]?(attacc\w+|attack\w*|incident\w*) | hackerat\w+ | hacked | hack | violat[oaie]
  | incident\w*\s+(informatic\w+|cyber|di\s+(cyber)?sicurezza) | (security|cybersecurity)\s+incident
  | data\s?(breach\w*|leak\w*|theft) | breach(es|ed)? | ransomware
  | violazione\s+(dei|di|dati|informatica) | access\w+\s+(non\s+autorizzat\w+|abusiv\w+) | unauthorized\s+access
  | (rubat\w+|sottratt\w+|trafugat\w+|espost\w+)\b.{0,40}\bdati | dati\b.{0,40}\b(rubat\w+|sottratt\w+|trafugat\w+|espost\w+)
  | furto\s+(di|dei)\s+dati | (stole|steal|stolen|exposes?|exposed)\b.{0,60}\b(data|details|records|information|cards?|credentials)
  | (data|details|records|information|credentials)\b.{0,40}\b(stolen|exposed|leaked)
  | hacker\w*\b.{0,40}\b(rub\w+|colpi\w+|viola\w+|attacc\w+|sottra\w+|stole|steal|hit) | (colpit\w+|attaccat\w+)\b.{0,20}\bhacker
)\b""", re.I | re.X)
# Il titolo parla di vulnerabilita, prodotti o guide, non di una vittima
ESCLUSO = re.compile(r"""\b(
    CVE-\d+ | vulnerabilit\w+ | vulnerabilities | vulnerability | flaws? | zero[\s-]?days? | patch\w*
  | webinar | newsletter | podcast | whitepaper | cos['’]?\s?[eè]\b | what\s+is | how\s+to\s+(prevent|protect)
)\b""", re.I | re.X)


def is_incident(title: str) -> bool:
    return bool(INCIDENTE.search(title)) and not ESCLUSO.search(title)


def item(fonte: str, testata: str, titolo: str, link: str, data: dt.datetime, vittima: str = "") -> dict:
    key = f"{testata}|{titolo}".lower()
    return {"id": hashlib.sha256(key.encode()).hexdigest()[:16], "titolo": titolo[:300], "vittima": vittima[:200],
            "testata": testata, "fonte": fonte, "link": link, "data": iso(data)}


def parse_rss(raw: bytes, fonte: str) -> tuple[list[dict], int]:
    """Ritorna le voci che superano il filtro e quante ne sono state lette."""
    items, total = [], 0
    for node in ET.fromstring(raw).iter("item"):
        title = " ".join(html.unescape(node.findtext("title") or "").split())
        link = (node.findtext("link") or "").strip()
        try:
            date = email.utils.parsedate_to_datetime(node.findtext("pubDate") or "")
        except (TypeError, ValueError):
            continue
        total += 1
        source = (node.findtext("source") or "").strip()
        if source and title.endswith(f" - {source}"):
            title = title[:-len(source) - 3]  # Google News aggiunge il nome della testata
        if link.startswith("https://") and is_incident(title):
            items.append(item(fonte, source or fonte, title, link, date))
    return items, total


class Partial(Exception):
    """Lettura interrotta: in items ci sono le voci lette prima dell'errore."""
    def __init__(self, items: list[dict], cause: Exception):
        super().__init__(f"interrotta dopo {len(items)} voci ({cause})")
        self.items = items


def google_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for wait in (GOOGLE_PAUSE, 30):  # un solo nuovo tentativo, dopo una pausa lunga
        time.sleep(wait)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            error = e
            if e.code != 429:
                break
    raise error


def fetch_google(name: str, first: bool) -> tuple[list[dict], int]:
    """Legge gli ultimi 2 giorni (7 la prima volta), restringendo il periodo
    quando la ricerca raggiunge il limite di voci."""
    region, queries = GOOGLE[name]
    windows = (("when:7d",) if first else ()) + ("when:2d", "when:12h", "when:3h")
    items, total = [], 0
    # ordine casuale: se Google interrompe la lettura, non resta fuori sempre la stessa ricerca
    for query in random.sample(queries, len(queries)):
        for window in windows:
            q = urllib.parse.quote(f"({query}) {window}")
            try:
                found, n = parse_rss(google_get(f"{GOOGLE_NEWS}{region}&q={q}"), name)
            except Exception as e:
                raise Partial(items, e) from None
            items, total = items + found, total + n
            if n < GOOGLE_MAX * 0.9:
                break  # periodo coperto per intero
    return items, total


def fetch_cyberattacks() -> tuple[list[dict], int]:
    data = json.loads(http_get(CYBERATTACKS) or b"[]")
    items = []
    for x in data:
        date = parse_iso(x.get("added") or x.get("date"))
        link = x.get("url") or x.get("link") or ""
        if x.get("claim_gang") or not date or not link.startswith("https://"):
            continue
        items.append(item("ransomware.live", "ransomware.live", x.get("title") or x.get("victim") or "", link, date,
                          x.get("victim") or ""))
    return items, len(data)


def main() -> int:
    old = load_json(OUT_FILE, {})
    now = now_utc()
    known = old.get("fonti", {})  # una fonte nuova parte dagli ultimi 7 giorni
    sources = {**{name: (lambda n=name: fetch_google(n, not known.get(n, {}).get("ultima_lettura"))) for name in GOOGLE},
               **{name: (lambda n=name, u=url: parse_rss(http_get(u) or b"", n)) for name, url in RSS.items()},
               "ransomware.live": fetch_cyberattacks}
    entries = {x["id"]: x for x in old.get("voci", [])}
    status = {}
    for name, fetch in sources.items():
        last_ok = known.get(name, {}).get("ultima_lettura")
        try:
            found, total = fetch()
            if not total:
                raise RuntimeError("nessuna voce: formato cambiato o risposta anomala")
        except Exception as e:  # una fonte in errore non blocca le altre
            log(f"{name}: ERRORE {type(e).__name__}: {e}")
            status[name] = {"ok": False, "ultima_lettura": last_ok}
            found, total = getattr(e, "items", []), 0
        # lo stesso articolo ripreso da piu testate conta una volta sola
        titles = {x["titolo"].lower() for x in entries.values()}
        new = []
        for x in sorted(found, key=lambda x: x["data"]):
            if x["id"] not in entries and x["titolo"].lower() not in titles:
                titles.add(x["titolo"].lower())
                new.append(x)
        entries.update((x["id"], x) for x in new)
        status.setdefault(name, {"ok": True, "ultima_lettura": iso(now)})
        log(f"{name}: {total} lette, {len(found)} su incidenti, {len(new)} nuove")
    limit = {n: iso(now - dt.timedelta(days=RETENTION.get(n, RETENTION_DAYS))) for n in sources}
    items = sorted((x for x in entries.values() if x["data"] >= limit.get(x["fonte"], "")), key=lambda x: x["data"], reverse=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps({"aggiornato": iso(now), "fonti": status, "voci": items},
                                   ensure_ascii=False, indent=0), encoding="utf-8")
    log(f"Totale: {len(items)} voci")
    return 0 if any(s["ok"] for s in status.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
