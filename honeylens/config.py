"""Paths and settings.

There are two datasets and they never mix:
  synthetic - made-up test data in data/synthetic/
  real      - logs from the honeypot in data/ (raw logs go in data/raw/)
Choose one with the HONEYLENS_DATASET environment variable.
"""
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEED = 42
IST = "Asia/Kolkata"


@dataclass(frozen=True)
class Dataset:
    name: str
    data: Path

    @property
    def is_synthetic(self) -> bool:
        return self.name == "synthetic"

    @property
    def db(self) -> Path:
        return self.data / "honeylens.db"

    @property
    def raw(self) -> Path:
        return self.data / "raw"

    @property
    def images(self) -> Path:
        """Byte-images and file_stats.csv made from captured files (never the files themselves)."""
        return self.data / "malware_images"

    @property
    def outputs(self) -> Path:
        return ROOT / "outputs" / self.name

    @property
    def figures(self) -> Path:
        return self.outputs / "figures"


SYNTHETIC = Dataset("synthetic", ROOT / "data" / "synthetic")
REAL = Dataset("real", ROOT / "data")


def has_sessions(ds: Dataset) -> bool:
    if not ds.db.exists():
        return False
    con = sqlite3.connect(ds.db)
    try:
        return con.execute("SELECT EXISTS (SELECT 1 FROM sessions)").fetchone()[0] == 1
    except sqlite3.OperationalError:
        return False
    finally:
        con.close()


def current() -> Dataset:
    """The dataset in HONEYLENS_DATASET; if unset, real data when there is any, else synthetic."""
    name = os.environ.get("HONEYLENS_DATASET", "").strip().lower()
    if name == "real":
        return REAL
    if name == "synthetic":
        return SYNTHETIC
    if name:
        raise ValueError(f"HONEYLENS_DATASET must be 'real' or 'synthetic', not {name!r}")
    return REAL if has_sessions(REAL) else SYNTHETIC


def connect(ds: Dataset) -> sqlite3.Connection:
    """Open a dataset's database, creating the tables if needed."""
    ds.data.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(ds.db)
    con.executescript((ROOT / "schema.sql").read_text(encoding="utf-8"))
    con.execute("PRAGMA foreign_keys = ON")
    return con
