"""Cleaning: normalising text, labelling missing values and filling them in (FR-PRE-01 to 04)."""
import numpy as np
import pandas as pd
from sklearn.experimental import enable_iterative_imputer  # noqa: F401  (enables the import below)
from sklearn.impute import IterativeImputer, SimpleImputer

from .config import SEED

# Checked in order: "libssh2" must come before "libssh".
CLIENTS = [("libssh2", "libssh2"), ("libssh", "libssh"), ("paramiko", "Paramiko"), ("asyncssh", "AsyncSSH"),
           ("putty", "PuTTY"), ("openssh", "OpenSSH"), ("ssh-2.0-go", "Go"), ("nmap", "Nmap"), ("zgrab", "ZGrab")]

_LOST_CLOSE = ("MCAR", "The closing log line was lost")
_NO_LOCATION = ("MAR", "The location database does not know this IP range")

# Why each column can be empty.
MECHANISMS = {
    "abuse_score": ("MCAR", "AbuseIPDB quota ran out; lookups go in random order"),
    "is_scanner": ("MCAR", "GreyNoise quota ran out; lookups go in random order"),
    "on_blocklist": ("MCAR", "The blocklists have not been downloaded yet"),
    "duration_s": _LOST_CLOSE, "end_ist": _LOST_CLOSE, "attempts_per_min": _LOST_CLOSE, "duration_bin": _LOST_CLOSE,
    "protocol": ("MCAR", "The connect log line was lost"),
    "city": ("MAR", "The location database covers some countries' cities less well"),
    "country": _NO_LOCATION, "lat": _NO_LOCATION, "lon": _NO_LOCATION, "asn": _NO_LOCATION, "isp": _NO_LOCATION,
    "password_entropy": ("MNAR", "No password was tried, so there is nothing to measure. Do not impute"),
    "client_family": ("MNAR", "Telnet has no client banner, and some SSH scanners send none. Do not impute"),
    "cluster": ("not computed yet", "Filled in by notebook 04"),
    "out_z": ("not computed yet", "Filled in by notebook 02"),
    "out_iqr": ("not computed yet", "Filled in by notebook 02"),
    "out_iso": ("not computed yet", "Filled in by notebook 02"),
}


def client_family(banner) -> str | None:
    if not isinstance(banner, str) or not banner.strip():
        return None
    low = banner.strip().lower()
    return next((name for key, name in CLIENTS if key in low), "Other")


def normalise_events(events: pd.DataFrame) -> pd.DataFrame:
    """Tidy usernames, timestamps and banners. The raw values stay unchanged in the database."""
    out = events.copy()
    out["timestamp"] = pd.to_datetime(out["timestamp_utc"], utc=True, format="ISO8601")
    out["username"] = out["username"].astype(object).map(lambda u: u.strip().lower(), na_action="ignore")
    out["client_family"] = out["version"].map(client_family)
    return out


def missing_report(df: pd.DataFrame) -> pd.DataFrame:
    """Every column with gaps, how many, and why."""
    rows = [(c, int(n), round(100 * n / len(df), 2), *MECHANISMS.get(c, ("unclassified", "")))
            for c, n in df.isna().sum().items() if n > 0]
    out = pd.DataFrame(rows, columns=["column", "missing", "missing_pct", "mechanism", "reason"])
    return out.sort_values("missing_pct", ascending=False, ignore_index=True)


def imputers() -> dict:
    return {
        "mean": SimpleImputer(strategy="mean"),
        "median": SimpleImputer(strategy="median"),
        "mode": SimpleImputer(strategy="most_frequent"),
        "MICE": IterativeImputer(random_state=SEED, max_iter=10),
    }


def impute(df: pd.DataFrame, column: str, helpers: list[str]) -> pd.DataFrame:
    """`column` filled in by each method. MICE predicts it from `helpers`."""
    x = df[[column, *helpers]].astype(float)
    lo, hi = x[column].min(), x[column].max()
    out = {}
    for name, imp in imputers().items():
        data = x if name == "MICE" else x[[column]]
        out[name] = np.clip(imp.fit_transform(data)[:, 0], lo, hi)
    return pd.DataFrame(out, index=df.index)


def imputation_error(df: pd.DataFrame, column: str, helpers: list[str], hide: float = 0.2) -> pd.Series:
    """Hide some known values, fill them in, and measure how wrong each method is (RMSE; lower is better)."""
    known = df[df[column].notna()].reset_index(drop=True)
    hidden = np.random.default_rng(SEED).random(len(known)) < hide
    truth = known.loc[hidden, column].astype(float)
    test = known.copy()
    test[column] = test[column].astype(float).mask(hidden)
    filled = impute(test, column, helpers)
    return filled[hidden].sub(truth, axis=0).pow(2).mean().pow(0.5).round(2)
