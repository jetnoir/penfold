#!/usr/bin/env python3
"""hunt_rmt_null.py — fast empirical-null lambda_2 scorer (penfold.recon).

Originally _wave9_obsd/hunt_rmt_null_v2.py from the Security_Research campaign,
extracted 2026-05-26 for penfold v0.1.0.

Pure lambda2 + size-stratified empirical null (no Monte Carlo).

The rmt_null_test paper's key fix is size-confound correction: a function's
percentile within graphs of similar size. We do this empirically by binning
all functions of n in [n-bin, n+bin] and ranking by raw lambda2 within bin.
Same statistical shape as the K=200 ER null but ~100x faster, and arguably a
better null (uses the real CFG size distribution, not ER).

Lower percentile = bottlenecked compared to size peers = bug-shaped.

CLI:
    python -m penfold.recon.hunt_rmt_null <corpus.pkl> <out.json>
"""
import sys, os, pickle, json, time
from penfold.recon.rmt_null_test import lambda2_normalised
import networkx as nx
import numpy as np


EXCLUDE_FUNCS = {
    'eigrp_applymask', 'lsa_check', 'ax_pdutoostring', 'in6_prefixlen2mask',
    'rt_calc', 'applymask', 'applymask_v4', 'applymask_v6', 'm_get_sockaddr',
}

# Boilerplate to skip (sorting/macros/red-black tree)
NOISE_PATTERNS = ('_RB_', '_SPLAY_', '_TAILQ_', 'RB_INSERT', 'RB_REMOVE',
                  'RB_FIND', 'RB_NEXT', 'RB_PREV', '_compare', 'compare_',
                  '_cmp', 'cmp_')


def bin_for(n):
    # Logarithmic-ish bins: smaller bins for small n where density is high.
    if n < 20:  return (10, 20)
    if n < 30:  return (20, 30)
    if n < 50:  return (30, 50)
    if n < 80:  return (50, 80)
    if n < 120: return (80, 120)
    if n < 200: return (120, 200)
    return (200, 301)


def func_name(key):
    return key.rsplit('::', 1)[-1] if '::' in key else key


def is_noise(name):
    return any(p in name for p in NOISE_PATTERNS)


def main(corpus_path: str, out_path: str) -> None:
    t0 = time.time()
    with open(corpus_path, 'rb') as f:
        c = pickle.load(f)
    cfgs, labels = c['cfgs'], c['labels']
    print(f'loaded {len(cfgs)} cfgs in {time.time()-t0:.1f}s', flush=True)

    t1 = time.time()
    records = []
    for i, (k, G) in enumerate(cfgs.items()):
        n = G.number_of_nodes()
        m = G.number_of_edges()
        if n < 10 or n > 300:
            continue
        try:
            lam = lambda2_normalised(G)
        except Exception:
            continue
        if lam == 0.0:
            continue  # disconnected / singleton
        records.append({'key': k, 'n': n, 'm': m, 'lambda2': lam,
                        'label': int(labels.get(k, 0))})
        if (i+1) % 2000 == 0:
            print(f'  lambda2 progress {i+1}/{len(cfgs)} kept={len(records)} t={time.time()-t1:.1f}s', flush=True)
    print(f'computed lambda2 for {len(records)} fns in {time.time()-t1:.1f}s', flush=True)

    # Size-stratified empirical percentile.
    bins = {}
    for r in records:
        b = bin_for(r['n'])
        bins.setdefault(b, []).append(r['lambda2'])

    bin_sorted = {b: np.sort(np.array(v)) for b, v in bins.items()}

    for r in records:
        arr = bin_sorted[bin_for(r['n'])]
        # percentile = rank-position of r['lambda2'] among peers (lower = more bug-shaped)
        pct = float(np.searchsorted(arr, r['lambda2'], side='right')) / len(arr)
        r['percentile'] = 100.0 * pct
        r['bin_size'] = len(arr)

    records.sort(key=lambda r: (r['percentile'], r['lambda2']))

    # Top candidates excluding known bugs and structural-noise patterns.
    top_filtered = []
    for r in records:
        fn = func_name(r['key'])
        if fn in EXCLUDE_FUNCS:
            r['excluded'] = 'known_bug'
            continue
        if is_noise(fn):
            r['excluded'] = 'noise_pattern'
            continue
        top_filtered.append(r)
        if len(top_filtered) >= 60:
            break

    # Sanity: count how many positives land in top-N by percentile.
    positives_in_topN = {}
    for N in [50, 100, 200, 500, 1000]:
        top_keys = {r['key'] for r in records[:N]}
        pos_hit = sum(1 for k in top_keys if labels.get(k, 0))
        positives_in_topN[N] = pos_hit

    out = {
        'n_scored': len(records),
        'n_total_cfgs': len(cfgs),
        'runtime_seconds': round(time.time() - t0, 1),
        'bin_sizes': {f'{b[0]}-{b[1]}': len(v) for b, v in bin_sorted.items()},
        'positives_in_topN_unfiltered': positives_in_topN,
        'top60_filtered': top_filtered,
        'top50_raw_unfiltered': [
            {k: v for k, v in r.items() if k != 'excluded'}
            for r in records[:50]
        ],
    }
    with open(out_path, 'w') as f:
        json.dump(out, f, indent=2)
    print(f'wrote {out_path} t={time.time()-t0:.1f}s scored={len(records)} top_filtered={len(top_filtered)}', flush=True)
    print(f'positives_in_topN: {positives_in_topN} / 270 total', flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: python -m penfold.recon.hunt_rmt_null <corpus.pkl> <out.json>")
    main(sys.argv[1], sys.argv[2])
