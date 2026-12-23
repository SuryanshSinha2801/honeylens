"""Load Cowrie JSON logs into SQLite (FR-COL-05). Safe to re-run: lines already loaded are skipped."""
import csv
import ipaddress
import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path

from .config import Dataset

CONTENT = ("username", "password", "input", "version")
REQUIRED = ("eventid", "session", "src_ip", "timestamp")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def parse_line(line: str) -> dict | None:
    """One log line as an event, or None if it is damaged or not part of a session."""
    try:
        e = json.loads(line)
    except (ValueError, RecursionError):  # not JSON, or built to break the parser
        return None
    if not isinstance(e, dict) or not all(isinstance(e.get(k), str) and e[k] and e[k].isascii() for k in REQUIRED):
        return None
    try:
        # The IP goes into lookup URLs, so it must be an address and nothing else. "%" starts an IPv6 zone name.
        ipaddress.ip_address(e["src_ip"].replace("%", "/"))
        datetime.fromisoformat(e["timestamp"])
    except ValueError:
        return None
    if e.get("shasum") and not (isinstance(e["shasum"], str) and _SHA256.fullmatch(e["shasum"])):
        return None
    return e


def _text(value):
    """Attacker text exactly as logged, except half characters that UTF-8 (and so SQLite) cannot store."""
    if value is None:
        return None
    value = value if isinstance(value, str) else json.dumps(value)
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def _port(value):
    return value if type(value) is int and 0 <= value <= 65535 else None


def load_logs(con: sqlite3.Connection, raw: Path) -> dict:
    """Load every cowrie.json* file in `raw` and report what happened."""
    report = {"files": 0, "lines": 0, "bad_lines": 0, "duplicate_lines": 0, "new_events": 0}
    seen: set[tuple] = set()
    for path in sorted(raw.glob("cowrie.json*")):
        report["files"] += 1
        with path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
                    continue
                report["lines"] += 1
                e = parse_line(line)
                if e is None:
                    report["bad_lines"] += 1
                    continue
                content = tuple(_text(e.get(k)) for k in CONTENT)
                key = (e["session"], e["timestamp"], e["eventid"], *content)
                if key in seen:
                    report["duplicate_lines"] += 1
                    continue
                seen.add(key)
                con.execute("INSERT OR IGNORE INTO ip_enrichment (src_ip) VALUES (?)", (e["src_ip"],))
                con.execute("INSERT OR IGNORE INTO sessions (session, src_ip) VALUES (?, ?)", (e["session"], e["src_ip"]))
                added = con.execute(
                    "INSERT OR IGNORE INTO events (session, eventid, timestamp_utc, src_ip, src_port, dst_port,"
                    " username, password, input, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (e["session"], e["eventid"], e["timestamp"], e["src_ip"], _port(e.get("src_port")), _port(e.get("dst_port")), *content),
                ).rowcount
                report["new_events"] += added
                # Both event types carry a hash; tying this to `added` keeps re-runs from adding the file twice.
                if added and e["eventid"] in ("cowrie.session.file_download", "cowrie.session.file_upload") and e.get("shasum"):
                    con.execute("INSERT INTO downloads (session, sha256, url) VALUES (?, ?, ?)",
                                (e["session"], e["shasum"], _text(e.get("url"))))
    con.commit()
    return report


def load_file_stats(con: sqlite3.Connection, ds: Dataset) -> int:
    """Fill in file sizes and entropy from file_stats.csv (made on the VM by malware_images.py)."""
    path = ds.images / "file_stats.csv"
    if not path.exists():
        return 0
    with path.open(newline="", encoding="utf-8") as f:
        rows = [(int(r["size_bytes"]), float(r["entropy"]), r["sha256"]) for r in csv.DictReader(f)]
    con.executemany("UPDATE downloads SET size_bytes = ?, entropy = ? WHERE sha256 = ?", rows)
    con.commit()
    return len(rows)
