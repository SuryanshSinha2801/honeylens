"""HoneyLens dashboard. Start it with: streamlit run app.py"""
import html
import json

import networkx as nx
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from honeylens import config, features
from honeylens.graph import file_groups, from_links, load_links
from honeylens.text import safe, safe_counts
from honeylens.viz import ATTACK_COLOURS, BLUE, GRAY, GRID, MUTED, ORANGE

st.set_page_config(page_title="HoneyLens", page_icon=":material/hive:", layout="wide")
REFRESH_S = 3600  # FR-DSH-02
MAX_GRAPH_NODES = 250


@st.cache_data(ttl=REFRESH_S, show_spinner="Loading attacks...")
def load(name: str, db_changed: float):
    """Everything the page needs. `db_changed` makes a new pipeline run show up at once."""
    ds = config.REAL if name == "real" else config.SYNTHETIC
    con = config.connect(ds)
    try:
        df = features.load_dataset(con, ds)
        ev = features.load_events(con)
        links = load_links(con)
    finally:
        con.close()
    results = ds.outputs / "results.json"
    names = {}
    if results.exists():
        names = json.loads(results.read_text(encoding="utf-8")).get("04_dimensions_and_time", {}).get("clusters", {})
    keep = ["session", "ip_id", "start", "date", "hour", "country", "lat", "lon", "attack_type", "login_success", "cluster"]
    df = df[keep].copy()
    df["cluster"] = df["cluster"].map(lambda c: names.get(str(int(c)), f"Cluster {int(c)}"), na_action="ignore")
    ev = ev[["session", "eventid", "timestamp", "username", "password", "input"]]
    return df, ev[ev["eventid"].str.startswith(("cowrie.login", "cowrie.command.input"))], links


def style(fig: go.Figure, height: int = 340) -> go.Figure:
    fig.update_layout(height=height, margin={"l": 10, "r": 10, "t": 10, "b": 10}, plot_bgcolor="white", paper_bgcolor="white",
                      font={"color": MUTED}, legend={"orientation": "h", "y": 1.08, "x": 0})
    fig.update_xaxes(gridcolor=GRID, zeroline=False)
    fig.update_yaxes(gridcolor=GRID, zeroline=False)
    return fig


def show(fig: go.Figure, key: str) -> None:
    st.plotly_chart(fig, key=key, config={"displayModeBar": False})


ds = config.current()
st.title("HoneyLens")
if not config.has_sessions(ds):
    st.info("No data yet. Run `python run_pipeline.py --synthetic` to make test data, then reload this page.")
    st.stop()
if ds.is_synthetic:
    st.warning("**Synthetic test data.** These attacks were made up to test the dashboard, so nothing here is a finding.", icon=":material/science:")

df, ev, links = load(ds.name, ds.db.stat().st_mtime)

# --- filters (FR-DSH-03) -------------------------------------------------------------------------
first, last = df["start"].min().date(), df["start"].max().date()
c1, c2, c3 = st.columns(3)
dates = c1.date_input("Dates", (first, last), min_value=first, max_value=last)
countries = c2.multiselect("Country", sorted(df["country"].dropna().unique()), placeholder="All countries")
clusters = c3.multiselect("Attacker cluster", sorted(df["cluster"].dropna().unique()),
                          placeholder="All clusters" if df["cluster"].notna().any() else "Run notebook 04 first")
if len(dates) != 2:
    st.info("Pick an end date.")
    st.stop()
day = df["start"].dt.date
f = df[(day >= dates[0]) & (day <= dates[1])]
if countries:
    f = f[f["country"].isin(countries)]
if clusters:
    f = f[f["cluster"].isin(clusters)]
if f.empty:
    st.info("No attacks match these filters.")
    st.stop()
fe = ev[ev["session"].isin(f["session"])]

# --- headline numbers ----------------------------------------------------------------------------
k = st.columns(5)
k[0].metric("Attacks", f"{len(f):,}", border=True)
k[1].metric("Attacker IPs", f"{f['ip_id'].nunique():,}", border=True)
k[2].metric("Countries", f"{f['country'].nunique():,}", border=True)
k[3].metric("Got in", f"{f['login_success'].mean():.1%}", border=True, help="Share of attacks that logged in. Depends on which passwords the honeypot accepts.")
k[4].metric("Malware fetched",f"{(f['attack_type'] == 'Malware download').sum():,}", border=True)

# --- time series ---------------------------------------------------------------------------------
st.subheader("Attacks over time")
span = (dates[1] - dates[0]).days + 1
rule, unit = ("h", "hour") if span <= 4 else ("D", "day")
ts = f.groupby([pd.Grouper(key="start", freq=rule), "attack_type"], observed=False).size().unstack(fill_value=0)
fig = go.Figure([go.Bar(x=ts.index, y=ts[t], name=t, marker={"color": ATTACK_COLOURS[t], "line": {"color": "white", "width": 1}},
                        hovertemplate="%{x|%d %b %H:%M}<br>%{y:,} " + t.lower() + "<extra></extra>") for t in ts.columns])
fig.update_layout(barmode="stack", yaxis_title=f"Attacks per {unit}", bargap=0.2)
show(style(fig), "time")

# --- map and clock -------------------------------------------------------------------------------
left, right = st.columns([3, 2])
with left:
    st.subheader("Where they come from")
    geo = f.dropna(subset=["country", "lat"]).groupby("country").agg(n=("session", "size"), lat=("lat", "median"), lon=("lon", "median")).reset_index()
    if geo.empty:
        st.caption("No locations yet.")
    else:
        fig = go.Figure(go.Scattergeo(lat=geo["lat"], lon=geo["lon"], text=geo["country"] + ": " + geo["n"].map("{:,}".format) + " attacks", hoverinfo="text",
                                      marker={"size": 8 + 34 * np.sqrt(geo["n"] / geo["n"].max()), "color": BLUE, "opacity": 0.65, "line": {"width": 0}}))
        fig.update_geos(showcountries=True, countrycolor="#d8d8d8", landcolor="#f4f4f4", coastlinecolor="#d8d8d8", showframe=False)
        show(style(fig, 380), "map")
        st.caption("Location of the IP address. Attackers often use VPNs or hacked devices, so this may not be where they are.")
with right:
    st.subheader("Time of day (IST)")
    h = f["hour"].value_counts().reindex(range(24), fill_value=0)
    fig = go.Figure(go.Barpolar(r=h, theta=[i * 15 + 7.5 for i in h.index], width=[14] * 24, marker_color=[ORANGE if i == h.idxmax() else BLUE for i in h.index],
                                text=[f"{i:02d}:00-{i:02d}:59<br>{n:,} attacks" for i, n in h.items()], hoverinfo="text"))
    fig.update_polars(angularaxis={"direction": "clockwise", "rotation": 90, "tickvals": list(range(0, 360, 45)), "ticktext": [f"{i:02d}:00" for i in range(0, 24, 3)]},
                      radialaxis={"showticklabels": False, "gridcolor": GRID}, bgcolor="white")
    fig = style(fig, 380)
    fig.update_layout(margin={"l": 40, "r": 40, "t": 30, "b": 30})
    show(fig, "clock")
    st.caption(f"Busiest hour: {h.idxmax():02d}:00, with {h.max():,} attacks.")

# --- credentials ---------------------------------------------------------------------------------
left, right = st.columns(2)
for col, field, title in ((left, "username", "Most tried usernames"), (right, "password", "Most tried passwords")):
    with col:
        st.subheader(title)
        top = safe_counts(fe[field].dropna().value_counts(), 40).head(10).iloc[::-1]
        if top.empty:
            st.caption("No logins were tried.")
        else:
            fig = go.Figure(go.Bar(x=top.values, y=[f"{html.escape(v)} " for v in top.index], orientation="h", marker_color=BLUE, text=[f"{n:,}" for n in top.values],
                                   textposition="outside", cliponaxis=False, hovertemplate="%{y}: %{x:,} tries<extra></extra>"))
            fig.update_yaxes(type="category")
            fig.update_xaxes(showticklabels=False, showgrid=False)
            fig = style(fig)
            fig.update_layout(margin={"r": 50})
            show(fig, field)

# --- network graph -------------------------------------------------------------------------------
st.subheader("Attackers linked by shared malware")
sub = from_links(links[links["kind"] == "file"], f)
groups = file_groups(sub)
if not groups:
    st.caption("No malware was downloaded in this selection.")
else:
    shown, cut = set(), False
    for g in groups:
        if shown and len(shown) + len(g) > MAX_GRAPH_NODES:
            cut = True
            break
        shown |= g
    net = sub.edge_subgraph([e for e in sub.edges if "file" in (e[0][0], e[1][0]) and e[0] in shown and e[1] in shown])
    pos = nx.spring_layout(net, seed=config.SEED, k=0.3)
    xs, ys = [], []
    for a, b in net.edges:
        xs += [pos[a][0], pos[b][0], None]
        ys += [pos[a][1], pos[b][1], None]
    fig = go.Figure(go.Scatter(x=xs, y=ys, mode="lines", line={"color": GRAY, "width": 0.7}, hoverinfo="skip", showlegend=False))
    for kind, colour, size, label in (("ip", BLUE, 9, "attacker"), ("file", ORANGE, 14, "malware file")):
        ns = [n for n in net if n[0] == kind]
        fig.add_scatter(x=[pos[n][0] for n in ns], y=[pos[n][1] for n in ns], mode="markers", name=label, marker={"color": colour, "size": size, "line": {"color": "white", "width": 1}},
                        text=[f"{label} {n[1][:10]}<br>{net.degree(n)} links" for n in ns], hoverinfo="text")
    fig = style(fig, 440)
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    show(fig, "network")
    note = f"Attackers that fetched the same file are probably run by the same people. Largest group: {sum(n[0] == 'ip' for n in groups[0])} attackers."
    st.caption(note + (" Only the largest groups are drawn." if cut else ""))

# --- commands ------------------------------------------------------------------------------------
st.subheader("Latest commands")
cmds = fe[fe["eventid"] == "cowrie.command.input"].sort_values("timestamp", ascending=False).head(50)
if cmds.empty:
    st.caption("No commands were typed in this selection.")
else:
    table = cmds.merge(f[["session", "ip_id", "country"]], on="session")
    table["Time (IST)"] = table["timestamp"].dt.tz_convert(config.IST).dt.strftime("%d %b %H:%M:%S")
    # The leading ' stops a spreadsheet running the command as a formula if someone downloads this table.
    table["input"] = table["input"].map(safe).map(lambda c: "'" + c if c.startswith(("=", "+", "-", "@")) else c)
    st.dataframe(table[["Time (IST)", "country", "ip_id", "input"]].rename(columns={"country": "Country", "ip_id": "Attacker", "input": "Command"}),
                 hide_index=True, height=320)
st.caption(f"Data from {first:%d %b %Y} to {last:%d %b %Y}. Attackers are shown by anonymous id, never by IP address.")
