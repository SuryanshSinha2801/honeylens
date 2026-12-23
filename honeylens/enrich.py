"""Look up each attacker IP once and cache the answer in ip_enrichment (FR-COL-06, FR-COL-07).

Each source has its own status per IP:
  pending - not looked up yet (for example, today's quota ran out; the next run carries on)
  ok      - looked up
  failed  - looked up, but the source has nothing usable for this IP
IPs go in random order, so values missing because of quotas are missing completely at random (MCAR).
"""
import ipaddress
import json
import os
import random
import sqlite3
import time
from datetime import datetime, timezone

import requests

from .config import ROOT, SEED, Dataset

TIMEOUT = 20
# FireHOL level 1 also lists reserved ranges, which is harmless: honeypot visitors use public addresses.
BLOCKLISTS = {
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "blocklist_de": "https://lists.blocklist.de/lists/all.txt",
}


class QuotaExceeded(Exception):
    """This source will not answer any more today."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get(http, url: str, *, tries: int = 4, sleep=time.sleep, **kwargs):
    """GET with back-off. Returns the response, or raises QuotaExceeded on HTTP 429."""
    for attempt in range(tries):
        try:
            r = http.get(url, timeout=TIMEOUT, **kwargs)
        except (requests.ConnectionError, requests.Timeout):
            r = None
        if r is not None:
            if r.status_code == 429:
                raise QuotaExceeded(url)
            if r.status_code < 500:
                return r
        if attempt < tries - 1:
            sleep(2**attempt)
    raise requests.ConnectionError(f"No answer from {url.split('?')[0]} after {tries} tries")


def abuseipdb(http, ip: str, key: str, **kw) -> dict:
    r = get(http, "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"}, allow_redirects=False, **kw)  # never carry the key to another site
    if r.status_code in (401, 403):
        raise PermissionError("AbuseIPDB rejected the API key")
    if r.status_code != 200:
        return {"abuse_status": "failed"}
    return {"abuse_score": r.json()["data"]["abuseConfidenceScore"], "abuse_status": "ok"}


def greynoise(http, ip: str, key: str, **kw) -> dict:
    r = get(http, f"https://api.greynoise.io/v3/community/{ip}", headers={"key": key, "Accept": "application/json"},
            allow_redirects=False, **kw)
    if r.status_code in (401, 403):
        raise PermissionError("GreyNoise rejected the API key")
    if r.status_code == 404:  # GreyNoise has not seen this IP scanning
        return {"is_scanner": 0, "scanner_status": "ok"}
    if r.status_code != 200:
        return {"scanner_status": "failed"}
    return {"is_scanner": int(bool(r.json().get("noise"))), "scanner_status": "ok"}


def geolite(city_db, asn_db, ip: str) -> dict:
    import geoip2.errors

    out = {"geo_status": "failed"}
    try:
        c = city_db.city(ip)
        out = {"country": c.country.name, "city": c.city.name, "lat": c.location.latitude,
               "lon": c.location.longitude, "geo_status": "ok" if c.country.name else "failed"}
    except geoip2.errors.AddressNotFoundError:
        pass
    try:
        a = asn_db.asn(ip)
        out.update(asn=f"AS{a.autonomous_system_number}", isp=a.autonomous_system_organization)
    except geoip2.errors.AddressNotFoundError:
        pass
    return out


def parse_blocklist(text: str) -> list:
    """IPv4 networks in a blocklist; comments and blank lines are skipped."""
    nets = []
    for line in text.splitlines():
        entry = line.split("#")[0].strip()
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if net.version == 4:
            nets.append(net)
    return nets


def match_blocklists(ips: list[str], nets: list) -> set[str]:
    by_prefix: dict[int, set[int]] = {}
    for n in nets:
        by_prefix.setdefault(n.prefixlen, set()).add(int(n.network_address))
    hits = set()
    for ip in ips:
        try:
            value = int(ipaddress.IPv4Address(ip))
        except ValueError:  # IPv6: these lists cover IPv4 only
            continue
        if any((value >> (32 - p) << (32 - p)) in starts for p, starts in by_prefix.items()):
            hits.add(ip)
    return hits


def _save(con, ip: str, values: dict) -> None:
    cols = ", ".join(f"{k} = ?" for k in values)
    con.execute(f"UPDATE ip_enrichment SET {cols}, queried_at = ? WHERE src_ip = ?",  # nosec B608 - column names come from this file
                (*values.values(), _now(), ip))


def _pending(con, column: str) -> list[str]:
    ips = [r[0] for r in con.execute(f"SELECT src_ip FROM ip_enrichment WHERE {column} = 'pending' ORDER BY src_ip")]  # nosec B608
    random.Random(SEED).shuffle(ips)  # nosec B311 - sampling order, not a secret
    return ips


def run_source(con, column: str, lookup) -> str:
    """Look up every pending IP for one source, stopping quietly if the quota runs out."""
    ips, done, note = _pending(con, column), 0, ""
    for ip in ips:
        try:
            _save(con, ip, lookup(ip))
        except QuotaExceeded:
            note = " (quota reached; run again tomorrow)"
            break
        except (requests.RequestException, PermissionError) as e:
            note = f" (stopped: {e})"
            break
        done += 1
        if done % 50 == 0:
            con.commit()
    con.commit()
    return f"{done} of {len(ips)} looked up{note}"


def enrich_real(con: sqlite3.Connection) -> dict:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
    report, http = {}, requests.Session()

    city, asn = (ROOT / os.environ.get(var, f"data/geolite/{name}.mmdb")
                 for var, name in (("GEOLITE2_CITY", "GeoLite2-City"), ("GEOLITE2_ASN", "GeoLite2-ASN")))
    if city.exists() and asn.exists():
        import geoip2.database

        with geoip2.database.Reader(city) as c, geoip2.database.Reader(asn) as a:
            report["location"] = run_source(con, "geo_status", lambda ip: geolite(c, a, ip))
    else:
        report["location"] = "skipped: GeoLite2 files not found"

    for label, var, column, source in (("abuse score", "ABUSEIPDB_API_KEY", "abuse_status", abuseipdb),
                                       ("scanner flag", "GREYNOISE_API_KEY", "scanner_status", greynoise)):
        key = os.environ.get(var, "").strip()
        report[label] = (run_source(con, column, lambda ip: source(http, ip, key)) if key
                         else f"skipped: {var} not set in .env")

    report["blocklists"] = update_blocklists(con, http)
    return report


def download_blocklists(http) -> dict[str, list]:
    out = {}
    for name, url in BLOCKLISTS.items():
        try:
            r = get(http, url)
            out[name] = parse_blocklist(r.text) if r.status_code == 200 else []
        except (requests.RequestException, QuotaExceeded):
            out[name] = []
    return out


def update_blocklists(con: sqlite3.Connection, http) -> str:
    lists = download_blocklists(http)
    nets = [n for found in lists.values() for n in found]
    if not nets:  # leave earlier flags alone rather than marking everything "not listed"
        return "failed: no blocklist could be downloaded"
    ips = [r[0] for r in con.execute("SELECT src_ip FROM ip_enrichment")]
    hits = match_blocklists(ips, nets)
    con.executemany("UPDATE ip_enrichment SET on_blocklist = ? WHERE src_ip = ?", [(int(ip in hits), ip) for ip in ips])
    con.commit()
    sizes = ", ".join(f"{name} {len(found)} entries" for name, found in lists.items())
    return f"{len(hits)} of {len(ips)} IPs listed ({sizes})"


def enrich_synthetic(con: sqlite3.Connection, ds: Dataset) -> dict:
    """Use the made-up values. Never contacts a lookup service."""
    truth = json.loads((ds.data / "enrichment.json").read_text(encoding="utf-8"))
    ips = [r[0] for r in con.execute("SELECT src_ip FROM ip_enrichment")]
    for ip in ips:
        _save(con, ip, truth[ip])
    con.commit()
    return {"synthetic values": f"{len(ips)} IPs"}


def enrich(con: sqlite3.Connection, ds: Dataset) -> dict:
    return enrich_synthetic(con, ds) if ds.is_synthetic else enrich_real(con)
