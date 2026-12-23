"""Build the session table and the analysis dataset (FR-PRE-05, 06; FR-COL-08, 09)."""
import hashlib
import hmac
import secrets
import sqlite3

import numpy as np
import pandas as pd

from .clean import missing_report, normalise_events
from .config import IST, Dataset

ATTACK_TYPES = ["Scan", "Brute force", "Login only", "Command execution", "Malware download"]
NUMERIC = ["duration_s", "n_login_attempts", "n_unique_passwords", "password_entropy", "attempts_per_min",
           "n_commands", "ip_session_count", "abuse_score"]
BEHAVIOUR = ["duration_s", "n_login_attempts", "n_unique_passwords", "attempts_per_min", "n_commands", "ip_session_count"]
DURATION_BINS = [-0.001, 1, 5, 15, 60, 300, np.inf]
DURATION_LABELS = ["under 1 s", "1-5 s", "5-15 s", "15-60 s", "1-5 min", "over 5 min"]
PARTS_OF_DAY = ["Night (0-6)", "Morning (6-12)", "Afternoon (12-18)", "Evening (18-24)"]
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

# name: (unit, source, meaning)
DICTIONARY = {
    "session": ("", "Cowrie", "Session id"),
    "ip_id": ("", "derived", "Anonymous attacker id: a keyed hash of the IP"),
    "protocol": ("", "Cowrie", "ssh or telnet"),
    "attack_type": ("", "derived", "First rule that matches: malware download, command execution, login only, brute force, scan"),
    "start_ist": ("IST", "Cowrie", "When the session started"),
    "end_ist": ("IST", "Cowrie", "When the session ended"),
    "date": ("IST", "derived", "Start date"),
    "hour": ("0-23 IST", "derived", "Start hour"),
    "day_of_week": ("", "derived", "Start day"),
    "is_weekend": ("0/1", "derived", "Saturday or Sunday"),
    "part_of_day": ("", "derived", "Start hour in four bins"),
    "duration_s": ("seconds", "Cowrie", "Session length"),
    "duration_bin": ("", "derived", "Session length in six bins"),
    "n_login_attempts": ("count", "Cowrie", "Logins tried"),
    "login_success": ("0/1", "Cowrie", "A login was accepted. Depends on the passwords we chose to accept"),
    "n_unique_passwords": ("count", "Cowrie", "Different passwords tried"),
    "password_entropy": ("bits/character", "derived", "Mean Shannon entropy of the passwords tried"),
    "attempts_per_min": ("per minute", "derived", "Login attempts divided by session length (at least 1 second)"),
    "n_commands": ("count", "Cowrie", "Commands typed"),
    "downloaded_file": ("0/1", "Cowrie", "A file was downloaded or uploaded"),
    "client_family": ("", "Cowrie", "SSH client software"),
    "ip_session_count": ("count", "derived", "Sessions from the same IP in the whole dataset"),
    "country": ("", "GeoLite2", "Country of the IP, not necessarily of the attacker"),
    "city": ("", "GeoLite2", "City of the IP"),
    "lat": ("degrees", "GeoLite2", "Latitude"),
    "lon": ("degrees", "GeoLite2", "Longitude"),
    "asn": ("", "GeoLite2", "Network number"),
    "isp": ("", "GeoLite2", "Network owner"),
    "abuse_score": ("0-100", "AbuseIPDB", "How confident AbuseIPDB is that the IP is abusive"),
    "is_scanner": ("0/1", "GreyNoise", "Known to scan the whole internet"),
    "on_blocklist": ("0/1", "FireHOL, blocklist.de", "On a public blocklist"),
    "cluster": ("", "notebook 04", "Cluster number"),
    "out_z": ("0/1", "notebook 02", "Outlier by Z-score"),
    "out_iqr": ("0/1", "notebook 02", "Outlier by IQR"),
    "out_iso": ("0/1", "notebook 02", "Outlier by Isolation Forest"),
}


def shannon(text: str) -> float:
    """Entropy in bits per character."""
    if not text:
        return 0.0
    _, counts = np.unique(list(text), return_counts=True)
    p = counts / counts.sum()
    return float(max(0.0, -(p * np.log2(p)).sum()))


def load_events(con: sqlite3.Connection) -> pd.DataFrame:
    return normalise_events(pd.read_sql("SELECT * FROM events ORDER BY timestamp_utc, event_id", con))


def build_sessions(con: sqlite3.Connection) -> int:
    """Recompute the derived columns of `sessions` from `events`."""
    ev = load_events(con)
    if ev.empty:
        return 0
    g = ev.groupby("session")
    s = pd.DataFrame({"start": g["timestamp"].min(), "client_family": g["client_family"].first()})
    s["end"] = ev[ev["eventid"] == "cowrie.session.closed"].groupby("session")["timestamp"].max()
    s["duration_s"] = (s["end"] - s["start"]).dt.total_seconds()
    logins = ev[ev["eventid"].isin(["cowrie.login.failed", "cowrie.login.success"])]
    s["n_login_attempts"] = logins.groupby("session").size()
    s["login_success"] = logins["eventid"].eq("cowrie.login.success").groupby(logins["session"]).max().astype(int)
    s["n_unique_passwords"] = logins.groupby("session")["password"].nunique()
    s["password_entropy"] = logins["password"].dropna().map(shannon).groupby(logins["session"]).mean()
    s["n_commands"] = ev[ev["eventid"] == "cowrie.command.input"].groupby("session").size()
    s["downloaded_file"] = pd.read_sql("SELECT DISTINCT session, 1 AS d FROM downloads", con).set_index("session")["d"]
    counts = ["n_login_attempts", "login_success", "n_unique_passwords", "n_commands", "downloaded_file"]
    s[counts] = s[counts].astype(float).fillna(0).astype(int)
    for src, dst in (("start", "start_ist"), ("end", "end_ist")):
        s[dst] = s[src].dt.tz_convert(IST).map(lambda t: t.isoformat(timespec="milliseconds"), na_action="ignore")
    cols = ["start_ist", "end_ist", "duration_s", *counts, "password_entropy", "client_family"]
    rows = s[cols].astype(object).where(s[cols].notna(), None)
    con.executemany(f"UPDATE sessions SET {', '.join(c + ' = ?' for c in cols)} WHERE session = ?",  # nosec B608 - fixed column names
                    [(*r, sid) for sid, r in zip(rows.index, rows.itertuples(index=False, name=None))])
    con.commit()
    return len(s)


def attack_type(df: pd.DataFrame) -> pd.Series:
    """Label each session by the first rule that matches, most serious first."""
    return pd.Series(np.select(
        [df["downloaded_file"] == 1, (df["login_success"] == 1) & (df["n_commands"] > 0), df["login_success"] == 1,
         df["n_login_attempts"] > 0],
        ["Malware download", "Command execution", "Login only", "Brute force"], "Scan"), index=df.index)


def _salt(ds: Dataset) -> bytes:
    if ds.is_synthetic:
        return b"synthetic"
    path = ds.data / "ip_salt.txt"
    if not path.exists():
        path.write_text(secrets.token_hex(32), encoding="utf-8")
    return path.read_text(encoding="utf-8").strip().encode()


def load_dataset(con: sqlite3.Connection, ds: Dataset) -> pd.DataFrame:
    """The analysis dataset: one row per session. Contains src_ip, so use `public()` before sharing."""
    df = pd.read_sql("SELECT s.*, i.country, i.city, i.lat, i.lon, i.asn, i.isp, i.abuse_score, i.is_scanner,"
                     " i.on_blocklist FROM sessions s JOIN ip_enrichment i USING (src_ip) WHERE s.start_ist IS NOT NULL", con)
    # A column that is empty in every row loads as untyped None values, so set the number columns explicitly.
    numbers = ["duration_s", "password_entropy", "lat", "lon", "abuse_score", "is_scanner", "on_blocklist",
               "cluster", "out_z", "out_iqr", "out_iso"]
    df[numbers] = df[numbers].apply(pd.to_numeric)
    ports = pd.read_sql("SELECT session, MAX(dst_port) AS port FROM events WHERE dst_port IS NOT NULL GROUP BY session", con)
    df["protocol"] = df["session"].map(ports.set_index("session")["port"]).map({2222: "ssh", 22: "ssh", 2223: "telnet", 23: "telnet"})
    start = pd.to_datetime(df["start_ist"], format="ISO8601", utc=True).dt.tz_convert(IST)
    df["start"] = start
    df["date"] = start.dt.strftime("%Y-%m-%d")
    df["hour"] = start.dt.hour
    df["day_of_week"] = pd.Categorical(start.dt.day_name(), DAYS, ordered=True)
    df["is_weekend"] = (start.dt.dayofweek >= 5).astype(int)
    df["part_of_day"] = pd.cut(df["hour"], [0, 6, 12, 18, 24], right=False, labels=PARTS_OF_DAY)
    df["duration_bin"] = pd.cut(df["duration_s"], DURATION_BINS, labels=DURATION_LABELS)
    df["attempts_per_min"] = df["n_login_attempts"] / (df["duration_s"].clip(lower=1) / 60)
    df["ip_session_count"] = df.groupby("src_ip")["session"].transform("size")
    df["attack_type"] = pd.Categorical(attack_type(df), ATTACK_TYPES, ordered=True)
    salt = _salt(ds)
    ids = {ip: hmac.new(salt, ip.encode(), hashlib.sha256).hexdigest()[:12] for ip in df["src_ip"].unique()}
    df["ip_id"] = df["src_ip"].map(ids)
    return df.sort_values("start", ignore_index=True)


def public(df: pd.DataFrame) -> pd.DataFrame:
    """The dataset without IP addresses, in data-dictionary order (NFR-LEG-01)."""
    return df[list(DICTIONARY)]


def data_dictionary(df: pd.DataFrame) -> pd.DataFrame:
    pub = public(df)
    rows = [(c, str(pub[c].dtype), unit, source, meaning, round(100 * pub[c].isna().mean(), 2))
            for c, (unit, source, meaning) in DICTIONARY.items()]
    return pd.DataFrame(rows, columns=["name", "type", "unit", "source", "meaning", "missing_pct"])


def export(con: sqlite3.Connection, ds: Dataset) -> pd.DataFrame:
    """Write sessions.csv, data_dictionary.csv and missing_values.csv."""
    df = load_dataset(con, ds)
    ds.outputs.mkdir(parents=True, exist_ok=True)
    public(df).to_csv(ds.outputs / "sessions.csv", index=False)
    data_dictionary(df).to_csv(ds.outputs / "data_dictionary.csv", index=False)
    missing_report(public(df)).to_csv(ds.outputs / "missing_values.csv", index=False)
    return df
