"""Load Cowrie JSON logs into SQLite (FR-COL-05). Safe to re-run: lines already loaded are skipped."""
import csv
import json
import sqlite3
from pathlib import Path

from .config import Dataset

CONTENT = ("username", "password", "input", "version")


def parse_line(line: str) -> dict | None:
    """One log line as an event, or None if it is damaged or not part of a session."""
    try:
        e = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(e, dict) or not all(e.get(k) for k in ("eventid", "session", "src_ip", "timestamp")):
        return None
    return e


def _text(value):
    return value if value is None or isinstance(value, str) else json.dumps(value)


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
                    (e["session"], e["eventid"], e["timestamp"], e["src_ip"], e.get("src_port"), e.get("dst_port"), *content),
                ).rowcount
                report["new_events"] += added
                # Both event types carry a hash; tying this to `added` keeps re-runs from adding the file twice.
                if added and e["eventid"] in ("cowrie.session.file_download", "cowrie.session.file_upload") and e.get("shasum"):
                    con.execute("INSERT INTO downloads (session, sha256, url) VALUES (?, ?, ?)",
                                (e["session"], e["shasum"], e.get("url")))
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
