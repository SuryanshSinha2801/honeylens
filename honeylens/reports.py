"""Automatic EDA reports (FR-ADV-01). One failing does not stop the other."""
import warnings

import numpy as np
import pandas as pd

from .config import Dataset


def _ydata(df: pd.DataFrame, ds: Dataset) -> str:
    from ydata_profiling import ProfileReport

    path = ds.outputs / "report_ydata.html"
    ProfileReport(df, title=f"HoneyLens sessions ({ds.name} data)", minimal=True, progress_bar=False).to_file(path, silent=True)
    return path.name


def _sweetviz(df: pd.DataFrame, ds: Dataset) -> str:
    if not hasattr(np, "VisibleDeprecationWarning"):  # Sweetviz still expects this NumPy 1 name
        np.VisibleDeprecationWarning = np.exceptions.VisibleDeprecationWarning
    import sweetviz

    sweetviz.config_parser.read_string("[General]\nuse_cjk_font = 0")
    path = ds.outputs / "report_sweetviz.html"
    plain = df.copy()
    for c in plain.select_dtypes("category"):
        plain[c] = plain[c].astype(object)
    sweetviz.analyze(plain, pairwise_analysis="off").show_html(str(path), open_browser=False)
    return path.name


def make_reports(df: pd.DataFrame, ds: Dataset) -> None:
    df = df.drop(columns=["session", "start_ist", "end_ist"]).dropna(axis=1, how="all")
    ds.outputs.mkdir(parents=True, exist_ok=True)
    for name, make in (("ydata-profiling", _ydata), ("Sweetviz", _sweetviz)):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                print(f"{name}: saved {make(df, ds)}")
        except Exception as e:  # third-party tools; the rest of the notebook should still run
            print(f"{name}: FAILED ({type(e).__name__}: {e})")
