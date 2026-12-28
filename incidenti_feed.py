#!/usr/bin/env python3
"""
Feed degli incidenti informatici riportati dalla stampa, anche senza rivendicazione.

Fonti:
  - Google News, ricerche generiche in italiano (mai nomi di clienti o fornitori)
  - Cybersecurity360, Security Affairs, BleepingComputer (feed RSS)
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
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET

from cve_feed import OUT_DIR, http_get, iso, load_json, log, now_utc, parse_iso

OUT_FILE = OUT_DIR / "incidenti.json"
RETENTION_DAYS = 21  # copre un'assenza del PC di circa tre settimane

GOOGLE_NEWS = "https://news.google.com/rss/search?hl=it&gl=IT&ceid=IT:it&q="
GOOGLE_QUERIES = ('"attacco informatico" OR cyberattacco', '"attacco hacker" OR hackerato',
                  '"data breach" OR "violazione dei dati"', '"dati rubati" OR "rubati dati" OR "furto di dati"')
RSS = {
    "Cybersecurity360": "https://www.cybersecurity360.it/feed/",
    "Security Affairs": "https://securityaffairs.com/feed",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
}
CYBERATTACKS = "https://api.ransomware.live/v2/recentcyberattacks"

# Il titolo racconta un incidente
INCIDENTE = re.compile(r"""\b(
    attacc\w+\s+(informatic\w+|hacker|cyber|cibernetic\w+|ransomware|ddos)
  | sotto\s+attacco | attacco\s+(a|ad|al|alla|allo|agli|alle|ai|contro)
  | (cyber|ciber)[\s-]?(attacc\w+|attack\w*|incident\w*) | hackerat\w+ | hacked | violat[oaie]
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


def fetch_google(first: bool) -> tuple[list[dict], int]:
    items, total = [], 0
    for query in GOOGLE_QUERIES:
        q = f"({query}) when:{'7d' if first else '2d'}"
        found, n = parse_rss(http_get(GOOGLE_NEWS + urllib.parse.quote(q)) or b"", "Google News")
        items, total = items + found, total + n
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
    sources = {"Google News": lambda: fetch_google(not old),
               **{name: (lambda n=name, u=url: parse_rss(http_get(u) or b"", n)) for name, url in RSS.items()},
               "ransomware.live": fetch_cyberattacks}
    entries = {x["id"]: x for x in old.get("voci", [])}
    status = {}
    for name, fetch in sources.items():
        last_ok = old.get("fonti", {}).get(name, {}).get("ultima_lettura")
        try:
            found, total = fetch()
            if not total:
                raise RuntimeError("nessuna voce: formato cambiato o risposta anomala")
        except Exception as e:  # una fonte in errore non blocca le altre
            log(f"{name}: ERRORE {type(e).__name__}: {e}")
            status[name] = {"ok": False, "ultima_lettura": last_ok}
            continue
        new = [x for x in found if x["id"] not in entries]
        entries.update((x["id"], x) for x in new)
        status[name] = {"ok": True, "ultima_lettura": iso(now)}
        log(f"{name}: {total} lette, {len(found)} su incidenti, {len(new)} nuove")
    limit = iso(now - dt.timedelta(days=RETENTION_DAYS))
    items = sorted((x for x in entries.values() if x["data"] >= limit), key=lambda x: x["data"], reverse=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps({"aggiornato": iso(now), "fonti": status, "voci": items},
                                   ensure_ascii=False, indent=0), encoding="utf-8")
    log(f"Totale: {len(items)} voci")
    return 0 if any(s["ok"] for s in status.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
