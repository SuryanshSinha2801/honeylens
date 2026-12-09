"""Create the HoneyLens database. Safe to re-run: existing tables and data are kept.

Usage: python create_db.py [path/to/database.db]
"""
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
db_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "honeylens.db"
db_path.parent.mkdir(parents=True, exist_ok=True)

con = sqlite3.connect(db_path)
con.executescript((ROOT / "schema.sql").read_text(encoding="utf-8"))
tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
con.close()

print(f"{db_path}: {', '.join(tables)}")
