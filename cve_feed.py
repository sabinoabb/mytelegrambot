#!/usr/bin/env python3
"""
Feed CVE "Early Warning".

Legge fonti gratuite e pubbliche:
  - CISA KEV (mirror ufficiale su GitHub: cisagov/kev-data)
  - Record CVE (CVEProject/cvelistV5, file deltaLog.json + record JSON)
  - PoC pubbliche indicizzate da nomi-sec/PoC-in-GitHub

Tiene solo le CVE che soddisfano almeno un criterio:
  - CVSS >= 9.0 (v3.1 o v4.0, CNA o CISA-ADP)
  - PoC pubblica su GitHub
  - presenza nel catalogo CISA KEV

Scrive in docs/ (servita da GitHub Pages):
  - feed.xml   feed RSS 2.0
  - feed.json  stesso contenuto in JSON (comodo per i bot)
  - state.json stato interno (ultima esecuzione, KEV già visti, ...)

Solo libreria standard Python (3.9+) e il comando `git`.
"""

from __future__ import annotations

import datetime as dt
import email.utils
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from xml.sax.saxutils import escape

# --------------------------------------------------------------------------
# Configurazione (modificabile anche con variabili d'ambiente)
# --------------------------------------------------------------------------
OUT_DIR = Path(os.environ.get("FEED_OUT_DIR", Path(__file__).parent / "docs"))
SITE_URL = os.environ.get("FEED_SITE_URL", "").rstrip("/")  # es. https://utente.github.io/cve-feed
CVSS_MIN = float(os.environ.get("FEED_CVSS_MIN", "9.0"))
RETENTION_DAYS = int(os.environ.get("FEED_RETENTION_DAYS", "60"))  # voci più vecchie vengono rimosse
MAX_ITEMS = int(os.environ.get("FEED_MAX_ITEMS", "2000"))  # circa 3 settimane di CVE
BOOTSTRAP_HOURS = int(os.environ.get("FEED_BOOTSTRAP_HOURS", "24"))  # prima esecuzione: CVE/PoC delle ultime N ore
KEV_BOOTSTRAP_DAYS = int(os.environ.get("FEED_KEV_BOOTSTRAP_DAYS", "7"))  # prima esecuzione: KEV aggiunte negli ultimi N giorni
RECENT_UPDATE_DAYS = int(os.environ.get("FEED_RECENT_UPDATE_DAYS", "30"))  # record CVE aggiornati: solo se pubblicati da < N giorni
RSS_ITEMS = int(os.environ.get("FEED_RSS_ITEMS", "100"))

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
DELTALOG_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
POC_REPO = "https://github.com/nomi-sec/PoC-in-GitHub.git"
POC_RAW = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
POC_WEB = "https://github.com/nomi-sec/PoC-in-GitHub/blob/master/{year}/{cve}.json"

USER_AGENT = "cve-early-warning-feed/1.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

CRITERI_LABEL = {"cvss": "CVSS", "kev": "KEV", "poc": "PoC"}


# --------------------------------------------------------------------------
# Utilità
# --------------------------------------------------------------------------
def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        try:
            t = dt.datetime.strptime(s[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def http_get(url: str, timeout: int = 60, retries: int = 3) -> bytes | None:
    """GET con qualche tentativo. Ritorna None su 404."""
    last = None
    for _ in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last = e
        except Exception as e:  # rete instabile: riprova
            last = e
    raise RuntimeError(f"Download fallito: {url} ({last})")


def http_json(url: str, **kw):
    data = http_get(url, **kw)
    return None if data is None else json.loads(data)


def cve_year(cve: str) -> str:
    return cve.split("-")[1]


def cve_record_url(cve: str) -> str:
    _, year, num = cve.split("-")
    return CVE_RAW.format(year=year, bucket=int(num) // 1000, cve=cve)


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


# --------------------------------------------------------------------------
# Fonti
# --------------------------------------------------------------------------
def fetch_kev() -> dict[str, dict]:
    data = http_json(KEV_URL, timeout=120)
    kev = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
    log(f"KEV: {len(kev)} voci (catalogo {data.get('catalogVersion')})")
    return kev


def fetch_cve_delta(since: dt.datetime) -> tuple[set[str], set[str], str | None]:
    """CVE nuove e aggiornate in cvelistV5 dopo `since`."""
    log_entries = http_json(DELTALOG_URL, timeout=180)
    new, updated = set(), set()
    newest = None
    for entry in log_entries:
        t = parse_iso(entry.get("fetchTime"))
        if t is None or t <= since:
            continue
        newest = max(newest, t) if newest else t
        for r in entry.get("new", []):
            new.add(r["cveId"])
        for r in entry.get("updated", []):
            updated.add(r["cveId"])
    updated -= new
    log(f"cvelistV5: {len(new)} nuove, {len(updated)} aggiornate dal {iso(since)}")
    return new, updated, iso(newest) if newest else None


def fetch_poc_index(last_commit: str | None, since: dt.datetime) -> tuple[set[str], set[str], str]:
    """
    Clona PoC-in-GitHub senza scaricare il contenuto dei file (partial clone),
    restituisce: tutte le CVE con almeno una PoC, le CVE con una PoC comparsa
    per la prima volta dopo l'ultima esecuzione, l'ultimo commit visto.
    """
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "poc"
        shallow = (since - dt.timedelta(days=2)).strftime("%Y-%m-%d")
        subprocess.run(
            ["git", "clone", "-q", "--filter=blob:none", "--no-checkout",
             f"--shallow-since={shallow}", POC_REPO, str(repo)],
            check=True,
        )

        def git(*args: str) -> str:
            return subprocess.run(["git", "-C", str(repo), *args], check=True,
                                  capture_output=True, text=True).stdout

        head = git("rev-parse", "HEAD").strip()
        all_files = git("ls-tree", "-r", "--name-only", "HEAD").split()
        with_poc = {Path(f).stem for f in all_files if f.endswith(".json") and CVE_RE.match(Path(f).stem)}

        known = set(git("rev-list", "HEAD").split())
        if last_commit and last_commit in known:
            rng = [f"{last_commit}..HEAD"]
        else:
            rng = [f"--since={iso(since)}", "HEAD"]
        out = git("log", "--diff-filter=A", "--name-only", "--format=", *rng)
        first_poc = {Path(f).stem for f in out.split() if f.endswith(".json") and CVE_RE.match(Path(f).stem)}
    log(f"PoC-in-GitHub: {len(with_poc)} CVE con PoC, {len(first_poc)} con prima PoC nuova")
    return with_poc, first_poc, head


def fetch_poc_links(cve: str, limit: int = 5) -> list[dict]:
    data = http_json(POC_RAW.format(year=cve_year(cve), cve=cve)) or []
    data.sort(key=lambda r: (r.get("stargazers_count") or 0), reverse=True)
    return [{"url": r.get("html_url"), "descrizione": (r.get("description") or "").strip(),
             "stelle": r.get("stargazers_count") or 0} for r in data[:limit] if r.get("html_url")]


# --------------------------------------------------------------------------
# Parsing record CVE (formato CVE JSON 5.x)
# --------------------------------------------------------------------------
def best_cvss(containers: dict) -> dict | None:
    """Punteggio CVSS v4.0 / v3.1 più alto tra CNA e ADP (es. CISA-ADP)."""
    found = []
    sources = [("CNA", containers.get("cna", {}))]
    for adp in containers.get("adp", []) or []:
        sources.append((adp.get("providerMetadata", {}).get("shortName", "ADP"), adp))
    for name, c in sources:
        for m in c.get("metrics", []) or []:
            for key, ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1")):
                if key in m and isinstance(m[key].get("baseScore"), (int, float)):
                    found.append({"punteggio": float(m[key]["baseScore"]), "versione": ver,
                                  "vettore": m[key].get("vectorString", ""),
                                  "severity": m[key].get("baseSeverity", ""), "fonte": name})
    if not found:
        return None
    # punteggio più alto; a parità preferisce CNA e la versione più recente
    found.sort(key=lambda x: (x["punteggio"], x["fonte"] == "CNA", x["versione"]), reverse=True)
    return found[0]


def parse_record(rec: dict) -> dict:
    meta = rec.get("cveMetadata", {})
    cont = rec.get("containers", {})
    cna = cont.get("cna", {})
    desc = ""
    for d in cna.get("descriptions", []) or []:
        if d.get("lang", "").lower().startswith("en"):
            desc = d.get("value", "")
            break
    if not desc and cna.get("descriptions"):
        desc = cna["descriptions"][0].get("value", "")
    vendor = product = ""
    for a in cna.get("affected", []) or []:
        vendor = a.get("vendor") or vendor
        product = a.get("product") or product
        if vendor and product:
            break
    cwe = []
    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            if d.get("cweId"):
                cwe.append(d["cweId"])
    return {
        "stato": meta.get("state"),
        "pubblicata": meta.get("datePublished"),
        "aggiornata": meta.get("dateUpdated"),
        "titolo_cna": cna.get("title", ""),
        "descrizione": " ".join(desc.split()),
        "vendor": vendor if vendor.lower() not in ("n/a", "unknown") else "",
        "prodotto": product if product.lower() not in ("n/a", "unknown") else "",
        "cwe": sorted(set(cwe)),
        "cvss": best_cvss(cont),
        "assigner": meta.get("assignerShortName", ""),
    }


def fetch_records(cves: set[str]) -> dict[str, dict]:
    def one(cve):
        try:
            rec = http_json(cve_record_url(cve), timeout=30)
            return cve, parse_record(rec) if rec else None
        except Exception as e:
            log(f"  record {cve} non scaricato: {e}")
            return cve, None
    with ThreadPoolExecutor(max_workers=16) as ex:
        return {c: r for c, r in ex.map(one, sorted(cves)) if r}


# --------------------------------------------------------------------------
# Costruzione voci
# --------------------------------------------------------------------------
def criteria_for(cve: str, rec: dict | None, kev: dict, with_poc: set[str]) -> list[str]:
    c = []
    if rec and rec.get("cvss") and rec["cvss"]["punteggio"] >= CVSS_MIN:
        c.append("cvss")
    if cve in kev:
        c.append("kev")
    if cve in with_poc:
        c.append("poc")
    return c


def motivi(item: dict) -> list[str]:
    out = []
    cv = item.get("cvss")
    if "cvss" in item["criteri"] and cv:
        out.append(f"CVSS {cv['versione']} {cv['punteggio']:.1f} (>= {CVSS_MIN:.1f}, fonte {cv['fonte']})")
    if "kev" in item["criteri"] and item.get("kev"):
        k = item["kev"]
        s = f"Presente nel CISA KEV dal {k.get('dateAdded')}"
        if k.get("knownRansomwareCampaignUse") == "Known":
            s += ", uso noto in campagne ransomware"
        out.append(s)
    if "poc" in item["criteri"]:
        n = len(item.get("poc") or [])
        out.append("PoC pubblica su GitHub" + (f" ({n} repository indicizzati)" if n else ""))
    return out


def make_title(item: dict) -> str:
    parts = [item["cve"]]
    vp = " ".join(x for x in (item.get("vendor"), item.get("prodotto")) if x)
    if vp:
        parts.append(vp)
    tags = []
    if item.get("cvss"):
        tags.append(f"CVSS {item['cvss']['punteggio']:.1f}")
    tags += [CRITERI_LABEL[c] for c in ("kev", "poc") if c in item["criteri"]]
    title = " - ".join(parts)
    if tags:
        title += " [" + " | ".join(tags) + "]"
    if item.get("evento") == "aggiornamento":
        title = "AGGIORNAMENTO: " + title
    return title


def refresh_item(item: dict, rec: dict | None, kev: dict, poc_links: dict[str, list]) -> None:
    cve = item["cve"]
    if rec:
        for k in ("pubblicata", "descrizione", "titolo_cna", "cwe", "assigner"):
            if rec.get(k):
                item[k] = rec[k]
        for k in ("vendor", "prodotto"):
            if rec.get(k):
                item[k] = rec[k]
        if rec.get("cvss"):
            item["cvss"] = rec["cvss"]
    if cve in kev:
        k = kev[cve]
        item["kev"] = {x: k.get(x) for x in ("dateAdded", "dueDate", "vendorProject", "product",
                                             "vulnerabilityName", "knownRansomwareCampaignUse",
                                             "requiredAction", "shortDescription")}
        item["vendor"] = item.get("vendor") or k.get("vendorProject", "")
        item["prodotto"] = item.get("prodotto") or k.get("product", "")
        if not item.get("descrizione"):
            item["descrizione"] = k.get("shortDescription", "")
    if cve in poc_links:
        item["poc"] = poc_links[cve]
    links = [f"https://www.cve.org/CVERecord?id={cve}", f"https://nvd.nist.gov/vuln/detail/{cve}"]
    if "kev" in item["criteri"]:
        links.append("https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
    if "poc" in item["criteri"]:
        links.append(POC_WEB.format(year=cve_year(cve), cve=cve))
    item["riferimenti"] = links
    item["motivi"] = motivi(item)
    item["guid"] = f"{cve}#{'+'.join(item['criteri'])}"
    item["titolo"] = make_title(item)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def rfc822(s: str) -> str:
    return email.utils.format_datetime(parse_iso(s) or now_utc())


def item_html(item: dict) -> str:
    p = [f"<p><b>Motivo:</b> {escape('; '.join(item['motivi']))}</p>"]
    if item.get("cvss"):
        cv = item["cvss"]
        p.append(f"<p><b>CVSS {cv['versione']}:</b> {cv['punteggio']:.1f} {escape(cv.get('severity') or '')}"
                 f"<br/><code>{escape(cv.get('vettore') or '')}</code></p>")
    if item.get("descrizione"):
        p.append(f"<p>{escape(item['descrizione'])}</p>")
    if item.get("poc"):
        p.append("<p><b>PoC (da verificare prima dell'uso):</b><br/>" +
                 "<br/>".join(f'<a href="{escape(x["url"])}">{escape(x["url"])}</a>' for x in item["poc"]) + "</p>")
    p.append("<p>" + "<br/>".join(f'<a href="{escape(u)}">{escape(u)}</a>' for u in item["riferimenti"]) + "</p>")
    return "".join(p)


def write_rss(items: list[dict], path: Path, generated: str) -> None:
    self_url = f"{SITE_URL}/feed.xml" if SITE_URL else "feed.xml"
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
           "<channel>",
           "<title>Early Warning - CVE critiche, sfruttate o con PoC</title>",
           f"<link>{escape(SITE_URL or 'https://www.cve.org')}</link>",
           f'<atom:link href="{escape(self_url)}" rel="self" type="application/rss+xml"/>',
           "<description>CVE con CVSS &gt;= 9.0, PoC pubblica o presenti nel CISA KEV</description>",
           "<language>it-it</language>",
           f"<lastBuildDate>{rfc822(generated)}</lastBuildDate>",
           "<ttl>30</ttl>"]
    for it in items[:RSS_ITEMS]:
        out += ["<item>",
                f"<title>{escape(it['titolo'])}</title>",
                f"<link>{escape(it['riferimenti'][0])}</link>",
                f'<guid isPermaLink="false">{escape(it["guid"])}</guid>',
                f"<pubDate>{rfc822(it['aggiornato'])}</pubDate>"]
        out += [f"<category>{CRITERI_LABEL[c]}</category>" for c in it["criteri"]]
        out += [f"<description><![CDATA[{item_html(it)}]]></description>", "</item>"]
    out += ["</channel>", "</rss>", ""]
    path.write_text("\n".join(out), encoding="utf-8")


def write_json(items: list[dict], path: Path, generated: str) -> None:
    feed = {
        "titolo": "Early Warning - CVE critiche, sfruttate o con PoC",
        "generato": generated,
        "criteri": {"cvss": f"CVSS v3.1/v4.0 >= {CVSS_MIN}", "kev": "Presente nel CISA KEV",
                    "poc": "PoC pubblica indicizzata da nomi-sec/PoC-in-GitHub"},
        "voci": items,
    }
    path.write_text(json.dumps(feed, ensure_ascii=False, indent=1), encoding="utf-8")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    state_path, json_path, rss_path = OUT_DIR / "state.json", OUT_DIR / "feed.json", OUT_DIR / "feed.xml"
    state = load_json(state_path, {})
    feed = load_json(json_path, {})
    items: dict[str, dict] = {it["cve"]: it for it in feed.get("voci", [])}
    first_run = not state
    t0 = now_utc()
    bootstrap = t0 - dt.timedelta(hours=BOOTSTRAP_HOURS)

    # 1) KEV
    kev = fetch_kev()
    kev_seen = set(state.get("kev_visti", []))
    if first_run:
        limit = (t0 - dt.timedelta(days=KEV_BOOTSTRAP_DAYS)).date().isoformat()
        kev_new = {c for c, v in kev.items() if (v.get("dateAdded") or "") >= limit}
    else:
        kev_new = set(kev) - kev_seen

    # 2) PoC
    poc_since = parse_iso(state.get("poc_ultima_esecuzione")) or bootstrap
    with_poc, poc_new, poc_head = fetch_poc_index(state.get("poc_ultimo_commit"), poc_since)

    # 3) CVE nuove/aggiornate
    delta_since = parse_iso(state.get("cvelist_ultimo_fetch")) or bootstrap
    cve_new, cve_upd, delta_last = fetch_cve_delta(delta_since)

    # Record da scaricare: nuove CVE, aggiornate, KEV nuove, PoC nuove
    to_fetch = cve_new | cve_upd | kev_new | poc_new
    log(f"Scarico {len(to_fetch)} record CVE...")
    records = fetch_records(to_fetch)

    # Candidati
    candidates: dict[str, str] = {}  # cve -> origine
    for c in cve_new:
        candidates[c] = "nuova CVE"
    recent = (t0 - dt.timedelta(days=RECENT_UPDATE_DAYS))
    for c in cve_upd:  # aggiornamenti solo per CVE recenti (es. CVSS aggiunto dopo)
        r = records.get(c)
        if c in items or (r and (parse_iso(r.get("pubblicata")) or t0) >= recent):
            candidates.setdefault(c, "record aggiornato")
    for c in kev_new:
        candidates.setdefault(c, "aggiunta al KEV")
    for c in poc_new:
        candidates.setdefault(c, "nuova PoC")
    for c in items:  # voci già nel feed: verifica se entra nel KEV o compare una PoC
        candidates.setdefault(c, "verifica")

    # Valuta i criteri
    changes = []  # (cve, criteri, evento)
    for cve, origin in candidates.items():
        rec = records.get(cve)
        if rec and rec.get("stato") == "REJECTED":
            items.pop(cve, None)
            continue
        old = items.get(cve)
        if old and not rec:
            # nessun record nuovo: mantiene il CVSS già noto
            rec_view = {"cvss": old.get("cvss")}
        else:
            rec_view = rec
        crit = criteria_for(cve, rec_view, kev, with_poc)
        if not crit:
            continue
        if old is None:
            # PoC "storica" su una CVE vecchia aggiornata: non è una notizia
            if origin == "record aggiornato" and crit == ["poc"] and cve not in poc_new:
                continue
            changes.append((cve, crit, "nuova", origin))
        else:
            added = [c for c in crit if c not in old["criteri"]]
            if added:
                changes.append((cve, sorted(set(old["criteri"]) | set(crit), key=["cvss", "kev", "poc"].index),
                                "aggiornamento", "+".join(CRITERI_LABEL[a] for a in added)))
            elif rec and rec.get("cvss") != old.get("cvss"):
                refresh_item(old, rec, kev, {})  # dati aggiornati senza nuova notifica

    # Link alle PoC per le voci nuove/aggiornate con criterio PoC
    need_poc = {c for c, crit, _, _ in changes if "poc" in crit}
    poc_links = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        for c, links in zip(sorted(need_poc), ex.map(lambda x: fetch_poc_links(x), sorted(need_poc))):
            poc_links[c] = links

    stamp = iso(t0)
    for cve, crit, evento, origin in changes:
        item = items.get(cve) or {"cve": cve, "primo_inserimento": stamp, "storico": []}
        item["criteri"] = crit
        item["evento"] = evento
        item["aggiornato"] = stamp
        item["storico"].append({"data": stamp, "evento": evento,
                                "dettaglio": origin if evento == "nuova" else f"aggiunto criterio {origin}"})
        refresh_item(item, records.get(cve), kev, poc_links)
        items[cve] = item

    # Pulizia: età massima e numero massimo di voci
    cutoff = iso(t0 - dt.timedelta(days=RETENTION_DAYS))
    ordered = sorted((i for i in items.values() if i["aggiornato"] >= cutoff),
                     key=lambda i: (i["aggiornato"], i["cve"]), reverse=True)[:MAX_ITEMS]

    write_json(ordered, json_path, stamp)
    write_rss(ordered, rss_path, stamp)
    new_state = {
        "ultima_esecuzione": stamp,
        "cvelist_ultimo_fetch": delta_last or state.get("cvelist_ultimo_fetch") or iso(bootstrap),
        "poc_ultimo_commit": poc_head,
        "poc_ultima_esecuzione": stamp,
        "kev_visti": sorted(set(kev) | kev_seen),
    }
    state_path.write_text(json.dumps(new_state, indent=1), encoding="utf-8")
    n_new = sum(1 for c in changes if c[2] == "nuova")
    log(f"Fatto: {n_new} nuove voci, {len(changes) - n_new} aggiornamenti, {len(ordered)} voci nel feed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
