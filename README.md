# HoneyLens

Exploratory data analysis of real attacks on an SSH/Telnet honeypot (BACSE301). The requirements are in the
[SRS](https://claude.ai/artifact/N9Yhu8t8TWT932WAQ6aK7W).

Until the honeypot is running, everything works on **synthetic test data**: 21 days of made-up attacks. Synthetic data
lives in `data/synthetic/` and `outputs/synthetic/`, apart from real data, and every chart made from it is labelled.
Patterns in synthetic data were put there by the generator, so they are not findings.

## Setup (once)

Use Python 3.11. Some of the libraries do not support newer versions yet.

```powershell
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install --require-hashes -r requirements.lock
```

`requirements.lock` holds the exact tested versions with checksums, so a tampered or surprise release cannot get in.
`requirements.txt` lists only what the project uses directly. After changing it, rebuild the lock file with the command
at the top of `requirements.lock`.

## Run it

```powershell
python run_pipeline.py --synthetic   # make test data and build the dataset
python -m pytest                     # check that everything works
streamlit run app.py                 # the dashboard, at http://localhost:8501
```

Then open the notebooks in `notebooks/` in order (01 to 06), in VS Code or with `jupyter lab`. Notebooks 02 and 04
add the outlier flags and clusters to the database, so run them before using the cluster filter in the dashboard.

The notebooks and dashboard use real data automatically once there is some. To choose, set `HONEYLENS_DATASET`
to `real` or `synthetic` before starting them.

## With real data

1. Copy `.env.example` to `.env` and add your AbuseIPDB and GreyNoise keys. Never commit or share `.env`.
2. Download GeoLite2-City and GeoLite2-ASN from your MaxMind account into `data/geolite/`.
3. Copy the honeypot's `cowrie.json*` files from the VM into `data/raw/`.
4. Run `python run_pipeline.py`. Run it again each day: it only adds what is new, and carries on with lookups that a
   daily quota stopped.

**Captured malware never comes to the laptop.** On the VM, run `honeylens/malware_images.py` on Cowrie's downloads
folder and copy back only its output folder (pictures and `file_stats.csv`) into `data/malware_images/`.

## What is where

| Path | What it does | SRS |
|---|---|---|
| `schema.sql` | The four database tables | 7.2 |
| `honeylens/synthetic.py` | Makes the test data | |
| `honeylens/collect.py` | Loads logs into SQLite, skipping damaged and repeated lines | FR-COL-05, FR-PRE-01 |
| `honeylens/enrich.py` | Location, abuse score, scanner flag and blocklists for each IP | FR-COL-06, 07 |
| `honeylens/clean.py` | Tidying, missing-value labels, imputation | FR-PRE-02 to 04 |
| `honeylens/features.py` | One row per session, attack type, data dictionary, CSV export | FR-PRE-05 to 07, FR-COL-08, 09 |
| `honeylens/text.py`, `graph.py`, `malware_images.py` | Commands, the attacker network, malware pictures | FR-TXT, FR-ADV-03, FR-IMG |
| `honeylens/firewall.py` | Firewall simulation | 5.7 |
| `notebooks/` | One notebook per syllabus module, plus the firewall simulation | Modules 1 to 6 |
| `app.py` | Streamlit dashboard | FR-DSH |
| `outputs/<dataset>/` | `sessions.csv`, data dictionary, figures, reports and `results.json` | |

## Security

```powershell
python security_check.py
```

Run this before every commit and push. It looks for vulnerable packages, unsafe code, API keys, public IP addresses and
files that must stay private, both in the current files and in Git's history. It also checks that the dashboard is only
reachable from this laptop. Vulnerabilities that do not affect the project are listed with the reason.

Everything attackers type is treated as hostile: damaged or malicious log lines are skipped and counted, and usernames,
passwords and commands go through `text.safe()` before they are shown.

## Privacy

Exported files and the dashboard identify attackers by `ip_id`, a keyed hash of the IP. The key is in
`data/ip_salt.txt`, which stays on this laptop. Raw IP addresses stay in the database and are never published
(NFR-LEG-01).
