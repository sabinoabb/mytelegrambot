#!/usr/bin/env python3
"""
Elenco dei siti presi di mira da NoName057(16) con DDoSia.

Fonte: witha.name, che pubblica le liste di target distribuite dal gruppo.
Scrive docs/target_ddos.json con l'ultima lista, sovrascrivendo la precedente.
Pubblica solo i nomi dei siti, mai i parametri di attacco.

Questo repository e pubblico: non aggiungere qui nomi di clienti o fornitori.

Solo libreria standard Python (3.9+).
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
from zoneinfo import ZoneInfo

from cve_feed import OUT_DIR, http_json, iso, log, now_utc

OUT_FILE = OUT_DIR / "target_ddos.json"
SITE = "https://witha.name"
ID = re.compile(r"\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d")
HOST = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+")


def list_date(cfg_id: str) -> dt.datetime:
    # l'id riporta l'ora dell'Europa centrale, anche se il sito la indica come UTC
    local = dt.datetime.strptime(cfg_id, "%Y-%m-%d_%H-%M-%S").replace(tzinfo=ZoneInfo("Europe/Rome"))
    return local.astimezone(dt.timezone.utc)


def main() -> int:
    configs = (http_json(f"{SITE}/api/configs") or {}).get("items") or []
    ids = [c["id"] for c in configs if ID.fullmatch(str(c.get("id")))]
    if not ids:
        raise RuntimeError("nessuna lista trovata: formato cambiato o risposta anomala")
    last = max(ids)
    targets = (http_json(f"{SITE}/api/config/{last}") or {}).get("targets") or []
    hosts = {str(t.get("host") or "").strip().lower().rstrip(".") for t in targets}
    hosts = sorted(h for h in hosts if HOST.fullmatch(h))
    if not hosts:
        raise RuntimeError(f"lista {last} senza siti: formato cambiato o risposta anomala")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps({
        "aggiornato": iso(now_utc()), "gruppo": "NoName057(16)", "data_lista": iso(list_date(last)),
        "fonte": f"{SITE}/config/{last}", "target": hosts}, ensure_ascii=False, indent=0), encoding="utf-8")
    log(f"Target DDoS: lista {last}, {len(hosts)} siti")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # resta pubblicato l'elenco precedente
        log(f"Target DDoS: ERRORE {type(e).__name__}: {e}")
        sys.exit(1)
