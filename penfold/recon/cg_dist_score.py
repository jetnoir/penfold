#!/usr/bin/env python3
"""
cg_dist_score.py — Mk II call-graph signal (secondary ranker).

Originally tools/01_recon/call_graph_features.py from the Security_Research
campaign, extracted 2026-05-26 for penfold v0.1.0. Modestly useful as a
secondary signal alongside rmt_null_test (which remains primary).

Builds an INTRA-DAEMON call graph from OpenBSD C source using a fast regex
function-boundary + call-site scanner (libclang across thousands of files
blows the time budget). For each function in the bigger_corpus, computes:

    dist_from_wire   shortest hops to a function that itself calls one of
                     {recvfrom, recvmsg, recv, read, imsg_get, imsg_compose}
    caller_count     in-degree
    callee_count     out-degree
    is_wire_handler  dist_from_wire == 0
    dist_bucket      {0, 1, 2, 3, 4, 5p, inf}

Per task spec: pre-registered hypothesis is dist in {2,3,4} = HIGH bug-likelihood.

Output: ~/mkii_wave5/call_graph_signals.json
"""
import os, re, json, sys, pickle, collections
from pathlib import Path

SRC = Path(os.path.expanduser("~/mkii_wave5/openbsd-src"))
CORPUS = Path(os.path.expanduser("~/mkii_wave5/bigger_corpus.pkl"))
OUT = Path(os.path.expanduser("~/mkii_wave5/call_graph_signals.json"))

WIRE_FUNCS = {"recvfrom", "recvmsg", "recv", "read", "imsg_get", "imsg_compose"}

# Broader wire-proximity indicators: functions whose BODY references any of
# these tokens are treated as "touches wire-derived buffer" (hypothesis-revised
# wire-source set, since OpenBSD daemons use event-callback + imsg dispatch
# patterns that break the strict static caller-chain from recvfrom).
WIRE_BODY_TOKENS = (
    "imsg.data", "imsg->data", "imsg_get_data",
    "ibuf_get", "ibuf_read", "ibuf_skip",
    "EV_READ",       # event_set with EV_READ -> packet input callback
)
# Parameter-signature hints: a fn signature containing any of these is treated
# as receiving parsed wire bytes.
WIRE_PARAM_HINTS = (
    "struct imsg *", "struct imsg*",
    "struct ibuf *", "struct ibuf*",
)

# Daemons we care about (those appearing in the corpus)
def daemon_of(key):
    # key shape: "usr.sbin/eigrpd/util.c::eigrp_applymask" or "sbin/slaacd/engine.c::..."
    path = key.split("::")[0]
    parts = path.split("/")
    # usr.sbin/<daemon>/file.c  OR  sbin/<daemon>/file.c
    if len(parts) >= 3:
        return parts[1]  # the <daemon> component
    return None

# Function-boundary regex: returns matches at the position of "name(" preceded
# by a return type on its own line, followed by "{" within ~3 lines.
# Tolerant: matches "static int\nfoo(args)\n{".
# We instead use a brace-walker after locating candidate signatures.

SIG_RE = re.compile(
    r'(?m)^[A-Za-z_][\w\s\*\(\)\,]*?[\s\*]([A-Za-z_]\w+)\s*\([^;{]*?\)\s*\{'
)
# Identifier-call regex (very loose; we'll filter against the known symbol set).
CALL_RE = re.compile(r'\b([A-Za-z_]\w+)\s*\(')

C_KEYWORDS = {
    "if","for","while","switch","return","sizeof","else","do","case",
    "typeof","__attribute__","static","inline","const","struct","union","enum",
    "goto","break","continue","void","unsigned","signed","long","short","int",
    "char","float","double","extern","register","volatile","auto","typedef",
}

def iter_c_files(daemon):
    base = None
    for parent in ["usr.sbin", "sbin"]:
        cand = SRC / parent / daemon
        if cand.is_dir():
            base = cand; break
    if base is None: return
    for p in base.rglob("*.c"):
        yield p

def parse_file(path):
    """Return list of (func_name, body_text)."""
    try:
        text = path.read_text(errors="replace")
    except Exception:
        return []
    # Strip block comments and line comments to reduce false calls.
    text_nc = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
    text_nc = re.sub(r'//[^\n]*', ' ', text_nc)

    funcs = []
    # Find candidate signature starts.
    for m in SIG_RE.finditer(text_nc):
        name = m.group(1)
        if name in C_KEYWORDS: continue
        # Walk braces from m.end()-1 (which is the '{') to find matching close.
        start = m.end() - 1
        depth = 0
        i = start
        n = len(text_nc)
        body_start = None
        body_end = None
        while i < n:
            ch = text_nc[i]
            if ch == '{':
                if depth == 0: body_start = i
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    body_end = i; break
            i += 1
        if body_start is not None and body_end is not None:
            sig = text_nc[max(0, m.start()):m.end()]
            funcs.append((name, sig, text_nc[body_start+1:body_end]))
    return funcs

def main():
    print("[load] corpus...", flush=True)
    corpus = pickle.load(CORPUS.open("rb"))
    cfg_keys = list(corpus["cfgs"].keys())

    daemons = sorted({daemon_of(k) for k in cfg_keys if daemon_of(k)})
    print(f"[daemons] {len(daemons)}: {daemons}", flush=True)

    # Per-daemon: build symbol table {func_name: [(file_rel, body)]} and call graph.
    # NOTE: A given function name may appear in multiple daemons; we ALWAYS keep
    # daemon scope to avoid cross-daemon resolution.

    out_signals = {}

    for daemon in daemons:
        files = list(iter_c_files(daemon))
        if not files:
            print(f"[skip] {daemon}: no source dir", flush=True); continue

        # symbol_table: name -> list of (file_rel, body)
        sym = collections.defaultdict(list)
        for f in files:
            rel = str(f.relative_to(SRC))
            for name, sig, body in parse_file(f):
                sym[name].append((rel, sig, body))

        # Build calls graph at NAME granularity (intra-daemon).
        # For each defined function, scan body for identifier(... patterns that
        # match either (a) another defined symbol or (b) a WIRE function.
        all_names = set(sym.keys())
        # node id = (file_rel, name)  -- preserve file qualifier for output keying
        nodes = []
        node_calls = {}  # node -> set of callee_names (resolved within daemon)
        node_calls_wire = {}  # node -> bool (calls a wire func directly)
        for name, defs in sym.items():
            for (file_rel, sig, body) in defs:
                node = (file_rel, name)
                nodes.append(node)
                calls = set()
                wire_strict = False
                for m in CALL_RE.finditer(body):
                    callee = m.group(1)
                    if callee == name:  # skip self-recursion noise
                        continue
                    if callee in WIRE_FUNCS:
                        wire_strict = True
                    if callee in all_names:
                        calls.add(callee)
                # Broader wire-source: body references known wire-buffer tokens,
                # OR signature contains struct imsg*/struct ibuf* param.
                wire_broad = wire_strict
                if not wire_broad:
                    for tok in WIRE_BODY_TOKENS:
                        if tok in body: wire_broad = True; break
                if not wire_broad:
                    for tok in WIRE_PARAM_HINTS:
                        if tok in sig: wire_broad = True; break
                node_calls[node] = calls
                node_calls_wire[node] = wire_broad  # use BROAD set for BFS

        # Distance from wire: BFS on REVERSED edges starting from wire-handlers.
        # A "wire handler" is any node where node_calls_wire is True.
        # Then dist(X) = min hops from X to any wire-handler via the *call* edge
        # direction (X calls Y calls ... calls wire-handler).
        # Convenient: reverse-edge BFS from wire-handlers gives caller distance.

        # name->set(file_rel, name) of definitions
        name_to_nodes = collections.defaultdict(list)
        for n in nodes: name_to_nodes[n[1]].append(n)

        # Forward adjacency: node -> [callee nodes]
        fwd = {}
        for n in nodes:
            adj = []
            for callee_name in node_calls[n]:
                for nn in name_to_nodes.get(callee_name, []):
                    adj.append(nn)
            fwd[n] = adj
        # Reverse adjacency for BFS from wire-handlers backward to callers.
        rev = collections.defaultdict(list)
        for u, vs in fwd.items():
            for v in vs:
                rev[v].append(u)

        # BFS
        dist = {n: float("inf") for n in nodes}
        from collections import deque
        q = deque()
        for n in nodes:
            if node_calls_wire[n]:
                dist[n] = 0; q.append(n)
        # Forward BFS: wire-handlers seed at 0, distance to any function REACHED
        # from a wire-handler by following forward call edges (handler -> parser
        # -> deeper parser -> ...). This matches the hypothesis: "this function
        # is N hops downstream of wire input".
        while q:
            u = q.popleft()
            for child in fwd.get(u, []):
                if dist[child] > dist[u] + 1:
                    dist[child] = dist[u] + 1
                    q.append(child)

        # caller/callee counts at the (file_rel,name) granularity
        caller_count = {n: len(rev.get(n, [])) for n in nodes}
        callee_count = {n: len(fwd.get(n, [])) for n in nodes}

        # Emit signals: key as "<file_rel>::<name>"
        for (file_rel, name) in nodes:
            key = f"{file_rel}::{name}"
            d = dist[(file_rel, name)]
            if d == float("inf"): bucket = "inf"
            elif d >= 5: bucket = "5p"
            else: bucket = str(int(d))
            out_signals[key] = {
                "dist_from_wire": (None if d == float("inf") else int(d)),
                "caller_count": caller_count[(file_rel, name)],
                "callee_count": callee_count[(file_rel, name)],
                "is_wire_handler": bool(node_calls_wire[(file_rel, name)]),
                "dist_bucket": bucket,
            }

        print(f"[done] {daemon}: {len(nodes)} fn nodes, "
              f"wire_handlers={sum(1 for n in nodes if node_calls_wire[n])}, "
              f"reachable={sum(1 for n in nodes if dist[n] != float('inf'))}",
              flush=True)

    OUT.write_text(json.dumps(out_signals, indent=1))
    print(f"[write] {OUT}  ({len(out_signals)} entries)", flush=True)

    # Sanity check the 5 known positives
    print("\n=== KNOWN POSITIVES (sanity check) ===")
    for k in [
        "usr.sbin/eigrpd/util.c::eigrp_applymask",
        "usr.sbin/ospf6d/rde_lsdb.c::lsa_check",
        "usr.sbin/snmpd/ax.c::ax_pdutoostring",
        "sbin/dhcp6leased/engine.c::in6_prefixlen2mask",
        "sbin/slaacd/engine.c::in6_prefixlen2mask",
    ]:
        print(f"  {k}: {out_signals.get(k, 'MISSING')}")

if __name__ == "__main__":
    main()
