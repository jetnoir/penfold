#!/usr/bin/env python3
"""libclang_extractor.py — AST-based VIG extractor (penfold.recon).

Originally papers/paper1_prototype/libclang_extractor.py from the
Security_Research campaign, extracted 2026-05-26 for penfold v0.1.0.

Walks C source with libclang and emits a variable-interaction-graph (VIG)
per function, suitable for lambda_2 spectral scoring. Same VIG math as the
regex prototype it replaced — only the front-end variable extraction differs.

Environment knobs:
    PENFOLD_LIBCLANG_SO     — full path to libclang.so (default: common Linux path)
    PENFOLD_CLANG_BINDINGS  — extra sys.path entry for the python clang bindings
    PENFOLD_VIG_MODULE      — importable module providing cnf_to_vig + lambda2_macro
"""

import sys
import os
import glob
import time
import json
import numpy as np

_extra_bindings = os.environ.get("PENFOLD_CLANG_BINDINGS")
if _extra_bindings:
    sys.path.insert(0, _extra_bindings)

try:
    from clang import cindex
except ImportError:
    sys.stderr.write(
        "ERROR: python clang bindings not importable. Install via "
        "`pip install libclang`, or set PENFOLD_CLANG_BINDINGS to your tree.\n"
    )
    raise

_libclang_so = os.environ.get(
    "PENFOLD_LIBCLANG_SO",
    "/usr/lib/x86_64-linux-gnu/libclang-19.so.1",
)
if os.path.exists(_libclang_so):
    cindex.Config.set_library_file(_libclang_so)

# VIG math: caller supplies. In the original campaign these came from
# real_binary_validation in /tmp. We let the user inject via env var.
try:
    _vig_mod_name = os.environ.get("PENFOLD_VIG_MODULE", "real_binary_validation")
    _vig_mod = __import__(_vig_mod_name, fromlist=["cnf_to_vig", "lambda2_macro"])
    cnf_to_vig = _vig_mod.cnf_to_vig
    lambda2_macro = _vig_mod.lambda2_macro
except ImportError:
    cnf_to_vig = None
    lambda2_macro = None


# Identifiers we never want to treat as condition-variables
C_RESERVED = {
    'NULL', 'true', 'false', 'TRUE', 'FALSE',
    'sizeof', 'typeof',
}


def collect_decl_refs(cursor, names):
    """Walk a Cursor subtree and add every DeclRefExpr / MemberRefExpr name.

    For member accesses like `a->v4.s_addr` we record the FULL qualified
    chain as a single identifier so that two separate references to the
    same member become the same variable (e.g., src->v4.s_addr).
    """
    kind = cursor.kind
    if kind == cindex.CursorKind.DECL_REF_EXPR:
        spelling = cursor.spelling
        if spelling and spelling not in C_RESERVED:
            names.add(spelling)
    elif kind == cindex.CursorKind.MEMBER_REF_EXPR:
        # Reconstruct full member chain by walking children of the base
        base = list(cursor.get_children())
        chain = [cursor.spelling]
        cur = base[0] if base else None
        while cur is not None:
            if cur.kind == cindex.CursorKind.MEMBER_REF_EXPR:
                chain.append(cur.spelling)
                ch = list(cur.get_children())
                cur = ch[0] if ch else None
            elif cur.kind == cindex.CursorKind.DECL_REF_EXPR:
                chain.append(cur.spelling)
                cur = None
            else:
                ch = list(cur.get_children())
                cur = ch[0] if ch else None
        if chain:
            full = '.'.join(reversed([c for c in chain if c]))
            if full and full not in C_RESERVED:
                names.add(full)
        # Do not recurse: we've already pulled refs from the chain
        return
    for c in cursor.get_children():
        collect_decl_refs(c, names)


def split_logical(cond_cursor):
    """Split a condition on `&&` / `||` into separate sub-condition clauses.

    Returns a list of cursor-subtrees. Each sub-tree gets its variable set
    extracted independently and becomes a separate clause in the CNF.

    This matches the SAT intuition: `a && b` is two clauses {a}, {b};
    `a || b` is one clause {a, b}. For our VIG-building purposes we treat
    both similarly (each gets a clause). The important thing is we no
    longer lump `a && b && c && d` into one giant 4-variable clique.
    """
    pieces = []

    def walk(c):
        if c.kind == cindex.CursorKind.BINARY_OPERATOR:
            # libclang doesn't expose the operator directly via Python; we
            # peek the token stream for &&/||
            toks = [t.spelling for t in c.get_tokens()]
            if '&&' in toks or '||' in toks:
                children = list(c.get_children())
                if len(children) == 2:
                    walk(children[0])
                    walk(children[1])
                    return
        pieces.append(c)

    walk(cond_cursor)
    return pieces


def extract_clauses_from_function(func_cursor):
    """Walk a FunctionDecl subtree and build a list of clauses.

    Each conditional control-flow node (if/while/for/switch/?:) contributes
    one or more clauses. Compound `&&`/`||` conditions are split into
    sub-clauses (so we don't artificially clique 4 unrelated variables).
    """
    clauses = []

    def get_condition_cursor(node):
        """Return the cursor for the condition expression of a control node."""
        kind = node.kind
        children = list(node.get_children())
        if not children:
            return None
        # if/while: condition is the first child
        if kind in (cindex.CursorKind.IF_STMT, cindex.CursorKind.WHILE_STMT):
            return children[0]
        # do-while: condition is the second (after body)
        if kind == cindex.CursorKind.DO_STMT:
            return children[1] if len(children) > 1 else None
        # for: children are [init?, cond?, inc?, body]. Walk by looking for
        # the boolean-shape child; we just take all but the last (body) and
        # let collect_decl_refs gather everything.
        if kind == cindex.CursorKind.FOR_STMT:
            return None  # handled specially below
        # switch: condition is first child
        if kind == cindex.CursorKind.SWITCH_STMT:
            return children[0]
        # ?:: first child is condition
        if kind == cindex.CursorKind.CONDITIONAL_OPERATOR:
            return children[0]
        return None

    def walk(node):
        kind = node.kind
        if kind in (cindex.CursorKind.IF_STMT,
                    cindex.CursorKind.WHILE_STMT,
                    cindex.CursorKind.DO_STMT,
                    cindex.CursorKind.SWITCH_STMT,
                    cindex.CursorKind.CONDITIONAL_OPERATOR):
            cond = get_condition_cursor(node)
            if cond is not None:
                for sub in split_logical(cond):
                    names = set()
                    collect_decl_refs(sub, names)
                    if names:
                        clauses.append(sorted(names))
        elif kind == cindex.CursorKind.FOR_STMT:
            # The for has up to 4 children; the middle one (condition) is
            # what gates the loop. libclang doesn't always label children
            # so we extract from each non-body child and union them.
            children = list(node.get_children())
            if len(children) >= 2:
                # body is the last child; condition is typically children[1]
                # when present. To stay robust, gather refs from all but
                # the last (body) and treat as one clause.
                names = set()
                for c in children[:-1]:
                    collect_decl_refs(c, names)
                if names:
                    clauses.append(sorted(names))
        for c in node.get_children():
            walk(c)

    walk(func_cursor)
    return clauses


def analyse_function(func_cursor, source_file):
    clauses = extract_clauses_from_function(func_cursor)
    var_set = sorted({v for c in clauses for v in c})
    n_vars = len(var_set)
    n_clauses = len(clauses)
    idx = {v: i for i, v in enumerate(var_set)}
    int_clauses = [[idx[v] for v in c] for c in clauses]
    if n_vars >= 3 and n_clauses > 0:
        G = cnf_to_vig(int_clauses, n_vars)
        l2, biggest, n_comp = lambda2_macro(G)
    else:
        l2, biggest, n_comp = 0.0, n_vars, 1
    alpha = n_clauses / max(n_vars, 1)
    try:
        start = func_cursor.extent.start.line
        end = func_cursor.extent.end.line
        lines = end - start
    except Exception:
        lines = 0
    return {
        'function': func_cursor.spelling,
        'file': os.path.basename(source_file),
        'n_vars': n_vars,
        'n_clauses': n_clauses,
        'lines': lines,
        'alpha': alpha,
        'lambda2': l2,
        'var_set': var_set,
        'clauses': clauses,
    }


def parse_file(path, index, extra_args):
    """Parse one .c file. Returns (FunctionDecls list, parse_ok bool)."""
    args = [
        '-I' + os.path.dirname(path),
        '-D__OpenBSD__',
        '-D__unused=',
        '-w',  # suppress warnings, we don't care
    ] + extra_args
    try:
        tu = index.parse(
            path, args=args,
            options=(cindex.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES * 0
                     | cindex.TranslationUnit.PARSE_INCOMPLETE),
        )
    except Exception as e:
        return [], False, str(e)
    if tu is None:
        return [], False, 'tu is None'
    funcs = []
    for cursor in tu.cursor.get_children():
        # Only top-level functions defined in THIS file (skip headers)
        if cursor.kind != cindex.CursorKind.FUNCTION_DECL:
            continue
        if not cursor.is_definition():
            continue
        try:
            file_obj = cursor.location.file
        except Exception:
            file_obj = None
        if file_obj is None or os.path.abspath(file_obj.name) != os.path.abspath(path):
            continue
        funcs.append(cursor)
    return funcs, True, ''


def main():
    if len(sys.argv) < 2:
        print('Usage: libclang_extractor.py <source_dir> [output.json]',
              file=sys.stderr)
        sys.exit(1)
    src_dir = sys.argv[1]
    out_json = sys.argv[2] if len(sys.argv) > 2 else None

    c_files = sorted(glob.glob(os.path.join(src_dir, '*.c')))
    print(f'Parsing {len(c_files)} .c files in {src_dir}')
    print('=' * 100)

    index = cindex.Index.create()
    results = []
    parse_failures = []
    parse_warnings = []

    t0 = time.perf_counter()
    for path in c_files:
        funcs, ok, err = parse_file(path, index, [])
        if not ok:
            parse_failures.append((os.path.basename(path), err))
            continue
        if not funcs:
            parse_warnings.append((os.path.basename(path), 'no functions extracted'))
        for fc in funcs:
            try:
                r = analyse_function(fc, path)
                results.append(r)
            except Exception as e:
                parse_warnings.append(
                    (os.path.basename(path), f'{fc.spelling}: {e}'))
    dt = time.perf_counter() - t0
    print(f'Parsed in {dt:.2f}s, extracted {len(results)} function definitions')
    print(f'Parse failures: {len(parse_failures)}, warnings: {len(parse_warnings)}')
    for f, e in parse_failures:
        print(f'  FAILED  {f}: {e[:80]}')
    print()

    # Filter the same way as the regex extractor (n_vars>=3, n_clauses>=3)
    filt = [r for r in results if r['n_vars'] >= 3 and r['n_clauses'] >= 3]
    print(f'After filter (n_vars>=3, n_clauses>=3): {len(filt)} functions remain')
    print()

    # Combined score
    ALPHA_C = 4.267
    for r in filt:
        prox = float(np.exp(-((r['alpha'] - ALPHA_C) / 1.5) ** 2))
        r['alpha_prox'] = prox
        r['score'] = r['lambda2'] * prox

    ranked_score = sorted(filt, key=lambda r: -r['score'])
    ranked_alpha = sorted(filt, key=lambda r: -r['alpha_prox'])

    print('Top 20 by α · λ₂:')
    print(f"{'rk':>3} {'function':<32} {'file':<14} {'nv':>3} {'nc':>3} "
          f"{'α':>5} {'λ₂':>7} {'score':>7} {'lines':>5}")
    for i, r in enumerate(ranked_score[:20], 1):
        m = '<--' if r['function'] == 'eigrp_applymask' else ''
        print(f"{i:>3} {r['function']:<32} {r['file']:<14} "
              f"{r['n_vars']:>3} {r['n_clauses']:>3} {r['alpha']:>5.2f} "
              f"{r['lambda2']:>7.4f} {r['score']:>7.4f} {r['lines']:>5} {m}")

    print('\nTop 20 by α-only:')
    for i, r in enumerate(ranked_alpha[:20], 1):
        m = '<--' if r['function'] == 'eigrp_applymask' else ''
        print(f"{i:>3} {r['function']:<32} {r['file']:<14} "
              f"α={r['alpha']:>5.2f}  prox={r['alpha_prox']:>5.3f} {m}")

    print('\nWhere does eigrp_applymask rank?')
    for label, lst in [('α·λ₂', ranked_score), ('α-only', ranked_alpha)]:
        pos = next((i + 1 for i, r in enumerate(lst)
                    if r['function'] == 'eigrp_applymask'), None)
        if pos is None:
            print(f'  {label:>8}: NOT FOUND')
        else:
            r = next(r for r in lst if r['function'] == 'eigrp_applymask')
            print(f"  {label:>8}: rank {pos}/{len(lst)} "
                  f"(α={r['alpha']:.2f}, λ₂={r['lambda2']:.4f}, "
                  f"n={r['n_vars']}, m={r['n_clauses']})")

    interest = ['eigrp_applymask', 'prefixlen2mask6', 'tlv_decode_route',
                'recv_packet_eigrp', 'bad_addr_v6', 'eigrp_prefixcmp',
                'mask2prefixlen6']
    print('\nInterest list:')
    for fn in interest:
        rec = next((r for r in filt if r['function'] == fn), None)
        if rec is None:
            # Maybe it got filtered out — show raw
            raw = next((r for r in results if r['function'] == fn), None)
            if raw:
                print(f'  {fn:<22} FILTERED OUT  '
                      f'n_vars={raw["n_vars"]} n_clauses={raw["n_clauses"]}')
            else:
                print(f'  {fn:<22} NOT FOUND')
            continue
        ps = next(i + 1 for i, r in enumerate(ranked_score)
                  if r['function'] == fn)
        pa = next(i + 1 for i, r in enumerate(ranked_alpha)
                  if r['function'] == fn)
        print(f"  {fn:<22} α·λ₂ rank {ps:>3}  α-only rank {pa:>3}  "
              f"α={rec['alpha']:.2f}  λ₂={rec['lambda2']:.4f}  "
              f"n={rec['n_vars']} m={rec['n_clauses']}")

    # eigrp_applymask deep dive — print its variables + clauses
    am = next((r for r in results if r['function'] == 'eigrp_applymask'), None)
    if am:
        print('\neigrp_applymask deep dive:')
        print(f"  n_vars   = {am['n_vars']}")
        print(f"  n_clauses= {am['n_clauses']}")
        print(f"  variables: {am['var_set']}")
        for i, c in enumerate(am['clauses']):
            print(f"  clause {i}: {c}")

    if out_json:
        with open(out_json, 'w') as f:
            json.dump({
                'results': results,
                'filtered_count': len(filt),
                'parse_failures': parse_failures,
                'parse_warnings': parse_warnings,
            }, f, default=str, indent=1)
        print(f'\nSaved JSON to {out_json}')


if __name__ == '__main__':
    main()
