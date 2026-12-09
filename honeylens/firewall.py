"""Firewall simulation on recorded data (SRS section 5.7). Never touches a real firewall.

1. Learn block durations from the first `TRAIN_DAYS` days.
2. Replay every session in time order. An IP is blocked after a session ends, for a time set by
   how risky the session was. Count the sessions after the training days that would have been blocked.

It cannot measure wrongly blocked users: a honeypot gets almost no legitimate traffic.
"""
import numpy as np
import pandas as pd

TRAIN_DAYS = 10
MIN_TEST_DAYS = 4
RISK = {"Scan": "low", "Brute force": "medium", "Login only": "medium",
        "Command execution": "high", "Malware download": "high"}
LEVELS = ["low", "medium", "high"]
SHORTEST, LONGEST = pd.Timedelta(hours=1), pd.Timedelta(days=30)


def prepare(df: pd.DataFrame) -> pd.DataFrame:
    s = df[["src_ip", "start", "duration_s", "attack_type"]].sort_values("start", ignore_index=True)
    s["risk"] = s["attack_type"].astype(str).map(RISK)
    s["end"] = s["start"] + pd.to_timedelta(s["duration_s"].fillna(0), unit="s")
    s["day"] = (s["start"].dt.normalize() - s["start"].min().normalize()).dt.days
    return s


def check_length(s: pd.DataFrame) -> None:
    days = int(s["day"].max()) + 1
    if days < TRAIN_DAYS + MIN_TEST_DAYS:
        raise ValueError(f"The simulation needs at least {TRAIN_DAYS + MIN_TEST_DAYS} days of data; there are {days}")


def learn_durations(s: pd.DataFrame, quantile: float = 0.9) -> dict[str, pd.Timedelta]:
    """Block long enough to cover 90% of the return visits seen in the training days."""
    train = s[s["day"] < TRAIN_DAYS].copy()
    train["gap"] = (train.groupby("src_ip")["start"].shift(-1) - train["end"]).clip(lower=pd.Timedelta(0))
    out, shortest = {}, SHORTEST
    for level in LEVELS:
        gaps = train.loc[train["risk"] == level, "gap"].dropna()
        learned = gaps.quantile(quantile) if len(gaps) >= 10 else shortest
        # A riskier IP is never blocked for less time than a safer one.
        out[level] = shortest = min(max(learned, shortest), LONGEST)
    return out


def replay(s: pd.DataFrame, durations: dict[str, pd.Timedelta]) -> pd.DataFrame:
    """Mark each session as blocked or not. `attrs["blocks"]` keeps each IP's blocked periods."""
    until: dict[str, pd.Timestamp] = {}
    periods: dict[str, list] = {}
    blocked = np.zeros(len(s), dtype=bool)
    for i, (ip, start, end, risk) in enumerate(zip(s["src_ip"], s["start"], s["end"], s["risk"])):
        if ip in until and start < until[ip]:
            blocked[i] = True
            continue
        release = max(until.get(ip, end), end + durations[risk])
        mine = periods.setdefault(ip, [])
        if mine and end <= mine[-1][1]:  # still blocked from before: extend that period
            mine[-1][1] = release
        else:
            mine.append([end, release])
        until[ip] = release
    r = s.assign(blocked=blocked)
    r.attrs["blocks"] = periods
    return r


def average_blocklist(r: pd.DataFrame) -> float:
    """How many IPs the firewall holds blocked at once, on average over the replayed days.
    Longer blocks stop more attacks but need a bigger list: this is their cost."""
    t0 = r["start"].min().normalize() + pd.Timedelta(days=TRAIN_DAYS)
    t1 = r["start"].max()
    held = sum((max(pd.Timedelta(0), min(b, t1) - max(a, t0)) for ps in r.attrs["blocks"].values() for a, b in ps), pd.Timedelta(0))
    return held / (t1 - t0)


def summarise(r: pd.DataFrame) -> dict:
    test = r[r["day"] >= TRAIN_DAYS]
    seen_before = r.duplicated("src_ip")[r["day"] >= TRAIN_DAYS]
    return {
        "test_sessions": len(test),
        "blocked": int(test["blocked"].sum()),
        "blocked_pct": round(100 * test["blocked"].mean(), 1),
        # An IP's first visit can never be blocked by rules learned from this honeypot alone.
        "best_possible_pct": round(100 * seen_before.mean(), 1),
        "average_blocked_ips": round(average_blocklist(r), 1),
    }


def simulate(df: pd.DataFrame) -> tuple[dict, pd.DataFrame, dict]:
    """(summary, sessions with a `blocked` column, learned durations)."""
    s = prepare(df)
    check_length(s)
    durations = learn_durations(s)
    r = replay(s, durations)
    return summarise(r), r, durations


def compare_fixed(df: pd.DataFrame, hours=(1, 6, 24, 72, 168, 720)) -> pd.DataFrame:
    """The same replay with one fixed block time for everyone."""
    s = prepare(df)
    check_length(s)
    rows = []
    for h in hours:
        d = dict.fromkeys(LEVELS, pd.Timedelta(hours=h))
        rows.append({"block_hours": h, **summarise(replay(s, d))})
    return pd.DataFrame(rows)
