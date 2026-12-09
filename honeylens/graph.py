"""Graph of attackers, the passwords they tried and the files they fetched (FR-ADV-03)."""
import sqlite3

import networkx as nx
import pandas as pd


def load_links(con: sqlite3.Connection) -> pd.DataFrame:
    """One row per (session, kind, value): each password tried and each file fetched."""
    return pd.concat([
        pd.read_sql("SELECT DISTINCT session, 'password' AS kind, password AS value FROM events WHERE password IS NOT NULL", con),
        pd.read_sql("SELECT DISTINCT session, 'file' AS kind, sha256 AS value FROM downloads", con),
    ], ignore_index=True)


def from_links(links: pd.DataFrame, df: pd.DataFrame) -> nx.Graph:
    """Graph of the sessions in `df` only. Nodes are (kind, value); attackers appear by anonymous id, never by IP."""
    ids = df.set_index("session")["ip_id"]
    t = links[links["session"].isin(ids.index)]
    G = nx.Graph()
    for session, kind, value in t.itertuples(index=False):
        ip = ("ip", ids[session])
        G.add_node(ip, kind="ip")
        G.add_node((kind, value), kind=kind)
        G.add_edge(ip, (kind, value))
    return G


def build_graph(con: sqlite3.Connection, df: pd.DataFrame) -> nx.Graph:
    return from_links(load_links(con), df)


def file_groups(G: nx.Graph) -> list[set]:
    """Groups of attackers connected through shared files, largest first. Passwords are ignored."""
    F = G.edge_subgraph([e for e in G.edges if "file" in (G.nodes[e[0]]["kind"], G.nodes[e[1]]["kind"])])
    return sorted((set(c) for c in nx.connected_components(F)), key=len, reverse=True)
