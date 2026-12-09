"""Run the whole data pipeline: logs -> database -> lookups -> analysis dataset.

    python run_pipeline.py --synthetic   make test data and process it
    python run_pipeline.py               process the real logs in data/raw/
"""
import argparse
import json

from honeylens import collect, config, enrich, features, malware_images, synthetic


def run(ds: config.Dataset) -> dict:
    report = {"dataset": ds.name}
    if ds.is_synthetic:
        report["generated"] = synthetic.generate(ds)
        malware_images.convert(ds.data / "files", ds.images)
    elif not any(ds.raw.glob("cowrie.json*")):
        raise SystemExit(f"No logs found. Copy cowrie.json files from the VM into {ds.raw}")
    con = config.connect(ds)
    try:
        report["loaded"] = collect.load_logs(con, ds.raw)
        collect.load_file_stats(con, ds)
        report["enriched"] = enrich.enrich(con, ds)
        report["sessions"] = features.build_sessions(con)
        df = features.export(con, ds)
    finally:
        con.close()
    report["attack_types"] = {k: int(v) for k, v in df["attack_type"].value_counts().items()}
    (ds.outputs / "pipeline_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--synthetic", action="store_true", help="make and use test data")
    ds = config.SYNTHETIC if ap.parse_args().synthetic else config.REAL
    print(json.dumps(run(ds), indent=2))
    print(f"\nDataset: {ds.outputs / 'sessions.csv'}")
    if ds.is_synthetic:
        print("This is synthetic test data. Patterns in it are not findings.")
