"""Shared chart style, colours and saving (FR-VIS-05, NFR-USE-02)."""
import json

import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.colors import LinearSegmentedColormap

from .config import Dataset
from .features import ATTACK_TYPES
from .text import safe, safe_counts

# Colour-blind-checked palette. Keep the order: it is what keeps neighbours distinguishable.
PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
BLUE, ORANGE, RED = PALETTE[0], PALETTE[1], PALETTE[7]
INK, MUTED, GRID, GRAY = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
ATTACK_COLOURS = dict(zip(ATTACK_TYPES, PALETTE))
SEQUENTIAL = LinearSegmentedColormap.from_list("hl_seq", ["#ffffff", "#cce3fd", "#6aabf1", "#257de0", "#0e3d7e"])
DIVERGING = LinearSegmentedColormap.from_list("hl_div", ["#257de0", "#efefef", "#ec4647"])
SYNTHETIC_NOTE = "Synthetic test data - not a finding"


def setup() -> None:
    plt.rcParams.update({
        "figure.dpi": 110, "figure.facecolor": "white", "figure.constrained_layout.use": True,
        "font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 10,
        "text.color": INK, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED,
        "axes.titlelocation": "left", "axes.titlesize": 12, "axes.titleweight": "bold", "axes.titlepad": 10,
        "axes.edgecolor": GRAY, "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "axes.grid.axis": "y", "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
        "axes.prop_cycle": plt.cycler(color=PALETTE), "lines.linewidth": 2, "legend.frameon": False,
    })


def save(fig, name: str, ds: Dataset) -> None:
    """Save a matplotlib figure as PNG, or a plotly figure as HTML. Synthetic charts are labelled."""
    ds.figures.mkdir(parents=True, exist_ok=True)
    if hasattr(fig, "write_html"):
        if ds.is_synthetic:
            fig.add_annotation(text=SYNTHETIC_NOTE, xref="paper", yref="paper", x=1, y=0, xanchor="right", yanchor="bottom",
                               yshift=-40, showarrow=False, font={"size": 11, "color": "#a32d2d"})
        fig.write_html(ds.figures / f"{name}.html", include_plotlyjs="cdn")
        return
    if ds.is_synthetic:
        fig.supxlabel(SYNTHETIC_NOTE, x=0.995, ha="right", fontsize=8, color="#a32d2d")
    fig.savefig(ds.figures / f"{name}.png", dpi=150, bbox_inches="tight")


def bar(ax, values: pd.Series, title: str, xlabel: str) -> None:
    """Ranked horizontal bars, largest at the top, each labelled with its value. Labels may be attacker text."""
    v = safe_counts(values).iloc[::-1]
    # A "$" starts a formula in matplotlib: a password like pa$$word would crash the chart.
    title = safe(title, 120).replace("$", r"\$")
    bars = ax.barh([i.replace("$", r"\$") for i in v.index], v.values, color=BLUE, height=0.65)
    ax.bar_label(bars, labels=[f"{x:,.0f}" for x in v.values], padding=3, color=MUTED, fontsize=9)
    ax.set(title=title, xlabel=xlabel)
    ax.grid(False)
    ax.margins(x=0.12)


def record(ds: Dataset, section: str, values: dict) -> None:
    """Keep key numbers for the report in results.json."""
    path = ds.outputs / "results.json"
    ds.outputs.mkdir(parents=True, exist_ok=True)
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    data["dataset"] = ds.name
    data[section] = values
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
