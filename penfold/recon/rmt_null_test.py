#!/usr/bin/env python3
"""rmt_null_test.py — Monte Carlo null hypothesis for the lambda_2 CFG ranker.

Originally tools/01_recon/rmt_null_test.py from the Security_Research campaign,
extracted 2026-05-26 for penfold v0.1.0. PRIMARY production ranker.


See rmt_null_test_DESIGN.md for the motivation. Briefly:
  - Compute lambda_2 (algebraic connectivity, normalised Laplacian) of an
    observed CFG.
  - Generate K random graphs of the same (n, m) under a null model.
  - Report where the observed lambda_2 falls in the null distribution.
  - LOWER tail is interesting: small lambda_2 == bottlenecked == bug-prone.

Public API:
    null_test(G, K=1000, null_model='connected_er', cache=None) -> dict

CLI:
    python rmt_null_test.py <cfg.gpickle> [--K 1000]
                            [--model {connected_er,configuration_model}]
                            [--json]
"""

from __future__ import annotations

import argparse
import json
import pickle
import sys
import time
from typing import Optional

import networkx as nx
import numpy as np
from scipy.sparse.linalg import eigsh


# ---------------------------------------------------------------------------
# Core spectral quantity
# ---------------------------------------------------------------------------

def lambda2_normalised(G: nx.Graph) -> float:
    """Second-smallest eigenvalue of the symmetric normalised Laplacian of the
    underlying undirected graph.

    Returns 0.0 if the graph is empty, singleton, or disconnected.
    """
    if G.is_directed():
        U = G.to_undirected()
    else:
        U = G
    n = U.number_of_nodes()
    if n < 2:
        return 0.0
    # Drop self-loops; normalized_laplacian_matrix tolerates them but it
    # changes the spectrum in confusing ways.
    if nx.number_of_selfloops(U) > 0:
        U = U.copy()
        U.remove_edges_from(nx.selfloop_edges(U))
    if not nx.is_connected(U):
        return 0.0
    L = nx.normalized_laplacian_matrix(U).astype(float)
    if n <= 50:
        # Dense path is faster and more numerically stable for small graphs.
        vals = np.linalg.eigvalsh(L.toarray())
        return float(np.sort(vals)[1])
    try:
        # Shift-invert near 0 to grab the smallest eigenvalues robustly.
        vals = eigsh(L, k=2, sigma=0.0, which="LM",
                     return_eigenvectors=False)
        return float(np.sort(vals)[1])
    except Exception:
        vals = np.linalg.eigvalsh(L.toarray())
        return float(np.sort(vals)[1])


# ---------------------------------------------------------------------------
# Null model samplers
# ---------------------------------------------------------------------------

def _sample_er_dag(n: int, m: int, rng: np.random.Generator) -> nx.DiGraph:
    """Random DAG: pick a topological order, sample m forward edges uniformly."""
    order = rng.permutation(n)
    max_edges = n * (n - 1) // 2
    m = min(m, max_edges)
    # Sample m unique edge indices from [0, max_edges) without materialising
    # the full pair list (which is O(n^2) memory).
    idx = rng.choice(max_edges, size=m, replace=False)
    # Map linear index k -> (i, j) with i<j in upper triangle.
    # Use the inverse triangular formula.
    # We solve: k = i*(2n-i-1)/2 + (j-i-1); easier to enumerate via a
    # vectorised search on cumulative row lengths.
    row_lens = np.arange(n - 1, -1, -1)  # row i has (n-1-i) entries
    cum = np.cumsum(row_lens)
    i = np.searchsorted(cum, idx, side="right")
    prev = np.where(i > 0, cum[np.clip(i - 1, 0, None)], 0)
    j = idx - prev + i + 1
    G = nx.DiGraph()
    G.add_nodes_from(range(n))
    edges = [(int(order[a]), int(order[b])) for a, b in zip(i, j)]
    G.add_edges_from(edges)
    return G


def sample_connected_er(n: int, m: int, rng: np.random.Generator,
                        max_tries: int = 20) -> nx.DiGraph:
    """Connected (weakly) ER DAG. Falls back to spanning-path + extras if
    rejection sampling fails."""
    if n < 2:
        G = nx.DiGraph()
        G.add_nodes_from(range(n))
        return G
    # Need at least n-1 edges to be connected.
    if m < n - 1:
        m = n - 1
    for _ in range(max_tries):
        G = _sample_er_dag(n, m, rng)
        if nx.is_weakly_connected(G):
            return G
    # Fallback: wire a spanning path along a random order, then add
    # remaining edges at random.
    order = rng.permutation(n)
    G = nx.DiGraph()
    G.add_nodes_from(range(n))
    for a, b in zip(order[:-1], order[1:]):
        G.add_edge(int(a), int(b))
    remaining = m - (n - 1)
    if remaining > 0:
        # Add forward edges in the same topo order, avoiding duplicates.
        present = set(G.edges())
        pool_size = n * (n - 1) // 2 - (n - 1)
        if pool_size <= 0:
            return G
        attempts = 0
        added = 0
        while added < remaining and attempts < remaining * 10:
            a = int(rng.integers(0, n - 1))
            b = int(rng.integers(a + 1, n))
            edge = (int(order[a]), int(order[b]))
            if edge not in present:
                G.add_edge(*edge)
                present.add(edge)
                added += 1
            attempts += 1
    return G


def sample_configuration_model(n: int, m: int, rng: np.random.Generator,
                               in_seq=None, out_seq=None) -> nx.DiGraph:
    """Directed configuration model preserving (in/out) degree distribution.

    If in_seq/out_seq are None, fall back to Poisson(m/n) sequences (this is
    only useful for the size-matched null when no degree info is available).
    The resulting graph may have self-loops and parallel edges; we collapse
    parallels and drop self-loops, which biases edge count slightly downward.
    """
    if in_seq is None or out_seq is None:
        avg = max(1.0, m / max(1, n))
        in_seq = rng.poisson(avg, size=n).tolist()
        out_seq = rng.poisson(avg, size=n).tolist()
        # Balance the sums.
        diff = sum(out_seq) - sum(in_seq)
        idx = 0
        while diff != 0 and idx < 10 * n:
            k = int(rng.integers(0, n))
            if diff > 0:
                if out_seq[k] > 0:
                    out_seq[k] -= 1
                    diff -= 1
            else:
                if in_seq[k] > 0:
                    in_seq[k] -= 1
                    diff += 1
            idx += 1
    try:
        G = nx.directed_configuration_model(in_seq, out_seq,
                                            seed=int(rng.integers(0, 2**31 - 1)))
    except nx.NetworkXError:
        # If sums don't balance, fall back to ER.
        return sample_connected_er(n, m, rng)
    G = nx.DiGraph(G)  # collapse parallel edges
    G.remove_edges_from(nx.selfloop_edges(G))
    # Ensure node label set is exactly range(n).
    if set(G.nodes()) != set(range(n)):
        G.add_nodes_from(range(n))
    return G


_NULL_MODELS = {
    "connected_er": sample_connected_er,
    "configuration_model": sample_configuration_model,
}


# ---------------------------------------------------------------------------
# Null distribution generation (with cache)
# ---------------------------------------------------------------------------

def _generate_null(n: int, m: int, K: int, null_model: str,
                   rng: np.random.Generator,
                   degree_info: Optional[tuple] = None) -> np.ndarray:
    sampler = _NULL_MODELS[null_model]
    out = np.empty(K, dtype=float)
    for k in range(K):
        if null_model == "configuration_model" and degree_info is not None:
            in_seq, out_seq = degree_info
            G = sampler(n, m, rng, in_seq=list(in_seq), out_seq=list(out_seq))
        else:
            G = sampler(n, m, rng)
        out[k] = lambda2_normalised(G)
    return out


def null_test(G: nx.DiGraph, K: int = 1000, null_model: str = "connected_er",
              cache: Optional[dict] = None, seed: int = 0) -> dict:
    """Monte Carlo null-distribution test for the lambda_2 ranker.

    Parameters
    ----------
    G : nx.DiGraph
        Observed CFG (or any directed graph). Treated as undirected for
        lambda_2.
    K : int
        Number of Monte Carlo samples.
    null_model : str
        One of {'connected_er', 'configuration_model'}.
    cache : dict or None
        If supplied, used to memoise null arrays keyed by (n, m, null_model, K).
        Pass `{}` to enable caching across multiple calls.
    seed : int
        Seed for the per-call RNG (only used when cache miss).

    Returns
    -------
    dict with keys:
        lambda2, p_value, percentile, null_mean, null_std,
        null_model, null_K, cached
    """
    if null_model not in _NULL_MODELS:
        raise ValueError(f"unknown null_model {null_model!r}; "
                         f"choose from {sorted(_NULL_MODELS)}")
    n = G.number_of_nodes()
    m = G.number_of_edges()
    lam_obs = lambda2_normalised(G)

    cache_key = (n, m, null_model, K)
    cached = False
    if cache is not None and cache_key in cache:
        null = cache[cache_key]
        cached = True
    else:
        rng = np.random.default_rng(seed)
        null = _generate_null(n, m, K, null_model, rng)
        if cache is not None:
            cache[cache_key] = null

    # Lower tail: P(null <= observed). Use <=, +1 smoothing optional.
    p = float((null <= lam_obs).mean())
    return {
        "lambda2": lam_obs,
        "p_value": p,
        "percentile": 100.0 * p,
        "null_mean": float(null.mean()),
        "null_std": float(null.std(ddof=1)) if len(null) > 1 else 0.0,
        "null_model": null_model,
        "null_K": K,
        "cached": cached,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _load_graph(path: str) -> nx.DiGraph:
    with open(path, "rb") as fh:
        obj = pickle.load(fh)
    if isinstance(obj, nx.Graph):
        return obj if obj.is_directed() else obj.to_directed()
    raise TypeError(f"unpickled object is {type(obj)!r}, expected networkx graph")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("graph", help="path to pickled networkx (Di)Graph")
    ap.add_argument("--K", type=int, default=1000,
                    help="number of Monte Carlo samples (default 1000)")
    ap.add_argument("--model", default="connected_er",
                    choices=sorted(_NULL_MODELS),
                    help="null model (default connected_er)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args(argv)

    G = _load_graph(args.graph)
    t0 = time.time()
    res = null_test(G, K=args.K, null_model=args.model, seed=args.seed)
    res["wall_seconds"] = round(time.time() - t0, 3)
    res["n"] = G.number_of_nodes()
    res["m"] = G.number_of_edges()
    res["graph_path"] = args.graph

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"graph        : {args.graph}")
        print(f"n, m         : {res['n']}, {res['m']}")
        print(f"lambda2      : {res['lambda2']:.6f}")
        print(f"null model   : {res['null_model']}  (K={res['null_K']})")
        print(f"null mean+sd : {res['null_mean']:.6f} +- {res['null_std']:.6f}")
        print(f"p (lower)    : {res['p_value']:.4f}")
        print(f"percentile   : {res['percentile']:.2f}")
        print(f"wall seconds : {res['wall_seconds']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
