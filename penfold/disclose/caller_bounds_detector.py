#!/usr/bin/env python3
"""
caller_bounds_detector.py — Mk II pipeline P5b helper.

Originally tools/05_disclose/caller_bounds_detector.py from the
Security_Research campaign, extracted 2026-05-26 for penfold v0.1.0.
Gate tool that catches caller-bounded "OOB" reports before send.

Given a target function name and a source-tree root, enumerate every call
site of that function. For each call site, surface:

  - file:line of the call
  - the immediate textual context (a few lines either side)
  - the argument list as a raw expression
  - a coarse symbolic length-expression for each argument that *looks* like
    a length (heuristic: arg name or expression contains 'len', 'size',
    'count', 'n', 'sz')
  - any visible constant upper bound for that length in the enclosing
    function context (very simple grep for `if (X > CONST)`,
    `X = MIN(X, CONST)`, etc. — surfacing, not solving)

This tool is **not a solver**. It is a surfacing aid for the human filling
in the CALLER-BOUNDS ANALYSIS block of a disclosure draft. It exists to
make the gate fast to fill in — read the JSON, decide the verdict.

Output: JSON to stdout (default) or --output.

USAGE

  python3 caller_bounds_detector.py \\
      --func az_nsec_wildcard_denial \\
      --source /home/<user>/mkii_wave5/openbsd-src \\
      --output /tmp/cb_az_nsec.json

DESIGN NOTES

  - Pure regex / grep over the source tree. No clang AST, no compile
    needed. Cheap and runnable on any host.
  - Recall is prioritised over precision: we'd rather over-report call
    sites than miss one and let an FP escape the gate.
  - The "constant upper bound" heuristic catches the obvious cases
    (DNS LDNS_MAX_DOMAINLEN=255, sizeof(struct sockaddr_storage), 16 for
    IPv6 bytes). It will miss caller-of-caller invariants — that's the
    human's job at gate-fill time.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path


# Common "this is a length" name patterns
LEN_TOKENS = ("len", "size", "count", "_n", "sz", "bytes", "nbytes")

# Known small-constant macros / sizes we recognise as bounds
KNOWN_SMALL_BOUNDS = {
    "LDNS_MAX_DOMAINLEN": 255,
    "MAXDNAME": 255,
    "NS_MAXDNAME": 1025,
    "MAXHOSTNAMELEN": 256,
    "IF_NAMESIZE": 16,
    "IFNAMSIZ": 16,
    "INET_ADDRSTRLEN": 16,
    "INET6_ADDRSTRLEN": 46,
}

# Regex for "if (expr > CONST)" or "if (expr >= CONST)" style post-checks
POSTCHECK_RE = re.compile(
    r"\bif\s*\(\s*([A-Za-z_][\w\->\.\[\]+\-*\s]*?)\s*(>=?|<=?)\s*"
    r"([A-Z_][A-Z0-9_]*|\d+|sizeof\s*\([^)]+\))\s*\)"
)

# Regex for "X = MIN(X, CONST)" / "X = min(X, CONST)" clamps
CLAMP_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:MIN|min|MINIMUM)\s*\(\s*\1\s*,\s*"
    r"([A-Z_][A-Z0-9_]*|\d+|sizeof\s*\([^)]+\))\s*\)"
)

# Regex for `log_assert(predicate(...))` / `assert(predicate(...))`
# documenting a precondition / design invariant on an arg.
ASSERT_INVARIANT_RE = re.compile(
    r"\b(?:log_assert|assert)\s*\(\s*([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\)"
)

C_EXTS = (".c", ".h")


def find_call_sites(func_name, source_root):
    """Walk source root, return list of (path, lineno, line_text)."""
    sites = []
    call_re = re.compile(r"(?<![\w])" + re.escape(func_name) + r"\s*\(")
    # A definition starts at column 0 (no leading whitespace) OR has a
    # return-type token at the same line, AND the args look like declarations
    # (contain `*` or type tokens like `struct`, `const`, `unsigned`, etc.).
    # Easiest robust signal: in a definition the LINE BEFORE often ends with
    # the return type (e.g. `static int\nfoo(...)`). We detect by checking
    # that the call is preceded by argument-type keywords.
    type_keywords_re = re.compile(
        r"\b(struct|union|const|unsigned|signed|static|inline|extern|void|"
        r"int|char|short|long|float|double|size_t|ssize_t|uint8_t|uint16_t|"
        r"uint32_t|uint64_t|time_t)\b"
    )
    for dirpath, _, filenames in os.walk(source_root):
        # skip obj/build dirs
        if "/.git" in dirpath or "/obj" in dirpath:
            continue
        for fn in filenames:
            if not fn.endswith(C_EXTS):
                continue
            fpath = os.path.join(dirpath, fn)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fp:
                    lines = fp.readlines()
            except OSError:
                continue
            for i, line in enumerate(lines):
                if not call_re.search(line):
                    continue
                # Definition heuristics:
                # 1. Previous non-empty line is a return type alone (e.g. `static int`)
                # 2. The args on this line contain type keywords (struct/const/etc)
                #    AND the call is NOT inside another expression (not preceded
                #    by `=`, `!`, `(`, `&&`, `||`, `,` on the same line)
                # 3. The line has no leading whitespace AND ends without `;`
                prev_line = ""
                for k in range(i - 1, -1, -1):
                    if lines[k].strip():
                        prev_line = lines[k].rstrip()
                        break
                prev_is_rettype = bool(
                    type_keywords_re.search(prev_line)
                    and not prev_line.endswith(";")
                    and not prev_line.endswith(",")
                    and "(" not in prev_line
                )
                # extract what's before the func name on this line
                m_call = call_re.search(line)
                before_call = line[: m_call.start()]
                in_expr = bool(re.search(r"[=!&|,(]\s*$", before_call.rstrip()))
                args_after = line[m_call.end():]
                args_have_types = bool(type_keywords_re.search(args_after))
                no_indent = line[0:1] not in (" ", "\t") if line else False

                is_definition = (
                    prev_is_rettype
                    or (no_indent and args_have_types and not in_expr)
                )
                if is_definition:
                    continue

                # Gather multi-line call text (until balanced parens)
                full_text = line.rstrip("\n")
                depth = full_text.count("(") - full_text.count(")")
                j = i
                while depth > 0 and j + 1 < len(lines):
                    j += 1
                    full_text += " " + lines[j].strip()
                    depth = full_text.count("(") - full_text.count(")")

                sites.append({
                    "file": os.path.relpath(fpath, source_root),
                    "line": i + 1,
                    "text": full_text,
                    "context_before": [l.rstrip("\n") for l in lines[max(0, i - 4):i]],
                    "context_after": [l.rstrip("\n") for l in lines[i + 1:i + 5]],
                })
    return sites


def extract_args(call_line, func_name):
    """Pull the argument list out of `func_name(...)`. Best-effort regex."""
    m = re.search(re.escape(func_name) + r"\s*\((.*)", call_line)
    if not m:
        return []
    rest = m.group(1)
    # naive paren-balanced extraction
    depth = 1
    end = 0
    for i, ch in enumerate(rest):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                end = i
                break
    else:
        # incomplete on this line (multi-line call); return raw
        return [rest.strip()]
    args_str = rest[:end]
    # split on top-level commas
    args = []
    cur = []
    d = 0
    for ch in args_str:
        if ch == "(" or ch == "[":
            d += 1
        elif ch == ")" or ch == "]":
            d -= 1
        if ch == "," and d == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def is_length_like(arg_expr):
    low = arg_expr.lower()
    return any(tok in low for tok in LEN_TOKENS)


def find_visible_bounds(source_root, file_rel, around_lineno, length_expr):
    """
    Walk back/forwards from around_lineno in the file, looking for a
    visible upper bound on `length_expr`: postcheck `if (length_expr >
    CONST) ...` or clamp `length_expr = MIN(length_expr, CONST)`.

    Returns list of {kind, const, lineno, text}.
    """
    abs_path = os.path.join(source_root, file_rel)
    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as fp:
            lines = fp.readlines()
    except OSError:
        return []
    # Search the enclosing function: walk backwards from around_lineno until
    # we hit a line at column 0 that ends with '{' (function open), then
    # walk forward until matching '}'. Cheap heuristic.
    start = 0
    for j in range(around_lineno - 1, -1, -1):
        if re.match(r"^\S.*\{\s*$", lines[j]):
            start = j
            break
    # find function end
    depth = 0
    end = len(lines)
    seen_open = False
    for j in range(start, len(lines)):
        for ch in lines[j]:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth == 0:
                    end = j + 1
                    break
        if seen_open and depth == 0:
            break

    findings = []
    # Build a regex for the length expression's "core token" — strip subscripts,
    # arrows, dots to get the bare-name(s) to match against postchecks.
    core = re.findall(r"[A-Za-z_]\w*", length_expr)
    if not core:
        return findings
    target_token = core[-1]  # rightmost identifier is usually the field

    for j in range(start, end):
        line = lines[j]
        if target_token not in line:
            continue
        m = POSTCHECK_RE.search(line)
        if m and target_token in m.group(1):
            findings.append({
                "kind": "postcheck",
                "var": m.group(1),
                "op": m.group(2),
                "const": m.group(3),
                "const_value": KNOWN_SMALL_BOUNDS.get(m.group(3)),
                "file": file_rel,
                "lineno": j + 1,
                "text": line.rstrip("\n"),
            })
        m2 = CLAMP_RE.search(line)
        if m2 and target_token == m2.group(1):
            findings.append({
                "kind": "clamp",
                "var": m2.group(1),
                "const": m2.group(2),
                "const_value": KNOWN_SMALL_BOUNDS.get(m2.group(2)),
                "file": file_rel,
                "lineno": j + 1,
                "text": line.rstrip("\n"),
            })
    return findings


def find_target_self_bounds(func_name, source_root):
    """
    Locate the target function definition and scan its body for self-bounding
    post-checks (e.g. `if (newlen > LDNS_MAX_DOMAINLEN) return ...`) or
    whitelist predicates (e.g. `prefixnet_is_nat64(x)`). These are the
    BOUNDED-BY-POSTCHECK / DESIGN-INVARIANT signals.
    """
    findings = []
    def_re = re.compile(r"^[\w\s\*]*\b" + re.escape(func_name) + r"\s*\([^;]*$",
                        re.MULTILINE)
    for dirpath, _, filenames in os.walk(source_root):
        if "/.git" in dirpath:
            continue
        for fn in filenames:
            if not fn.endswith(C_EXTS):
                continue
            fpath = os.path.join(dirpath, fn)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fp:
                    text = fp.read()
                    lines = text.splitlines()
            except OSError:
                continue
            if func_name not in text:
                continue
            # find definition (line starting with optional return-type + name + ( + no ;)
            for i, line in enumerate(lines):
                m = re.match(r"^(?:[\w\*]+\s+)*" + re.escape(func_name)
                             + r"\s*\(", line)
                # also accept previous-line return type
                prev = lines[i - 1] if i > 0 else ""
                prev_rt = bool(re.search(
                    r"\b(static|inline|void|int|size_t|ssize_t|uint\d+_t|"
                    r"struct|char|long)\b", prev)) and not prev.rstrip().endswith(";")
                name_here = re.match(r"^\s*" + re.escape(func_name) + r"\s*\(", line)
                if not (m or (prev_rt and name_here)):
                    continue
                # find function body: walk forward until first { then matched }
                depth = 0
                seen = False
                body_start = i
                body_end = i
                for j in range(i, len(lines)):
                    for ch in lines[j]:
                        if ch == "{":
                            depth += 1
                            seen = True
                        elif ch == "}":
                            depth -= 1
                            if seen and depth == 0:
                                body_end = j
                                break
                    if seen and depth == 0:
                        body_end = j
                        break
                if body_end <= body_start:
                    continue
                # scan body for post-checks / clamps
                rel = os.path.relpath(fpath, source_root)
                for k in range(body_start, body_end + 1):
                    L = lines[k]
                    m1 = POSTCHECK_RE.search(L)
                    if m1:
                        cv = KNOWN_SMALL_BOUNDS.get(m1.group(3))
                        try:
                            cv = cv if cv is not None else int(m1.group(3))
                        except (TypeError, ValueError):
                            pass
                        findings.append({
                            "kind": "self_postcheck",
                            "var": m1.group(1),
                            "op": m1.group(2),
                            "const": m1.group(3),
                            "const_value": cv if isinstance(cv, int) else None,
                            "file": rel,
                            "lineno": k + 1,
                            "text": L.rstrip(),
                        })
                    m3 = ASSERT_INVARIANT_RE.search(L)
                    if m3:
                        findings.append({
                            "kind": "self_invariant_assert",
                            "var": m3.group(2).strip(),
                            "op": "predicate",
                            "const": m3.group(1),  # predicate name
                            "const_value": None,
                            "file": rel,
                            "lineno": k + 1,
                            "text": L.rstrip(),
                        })
                    m2 = CLAMP_RE.search(L)
                    if m2:
                        cv = KNOWN_SMALL_BOUNDS.get(m2.group(2))
                        try:
                            cv = cv if cv is not None else int(m2.group(2))
                        except (TypeError, ValueError):
                            pass
                        findings.append({
                            "kind": "self_clamp",
                            "var": m2.group(1),
                            "const": m2.group(2),
                            "const_value": cv if isinstance(cv, int) else None,
                            "file": rel,
                            "lineno": k + 1,
                            "text": L.rstrip(),
                        })
                return findings  # first definition wins
    return findings


def suggest_verdict(call_sites, self_bounds=None):
    """
    Pre-registered failure mode: if every call site shows a length-like arg
    bounded by a small constant (≤ 255 or a known DNS/IPv6 macro), suggest
    BOUNDED-BY-CALLER. Else TRULY-UNBOUNDED-OR-UNKNOWN.
    """
    # Self-bounds first: if the target function itself contains a small-const
    # post-check on a length-like variable, suggest BOUNDED-BY-POSTCHECK.
    if self_bounds:
        for b in self_bounds:
            cv = b.get("const_value")
            const = b.get("const", "")
            kind = b.get("kind", "")
            if (cv is not None and cv <= 1025) or const.startswith("sizeof"):
                return f"BOUNDED-BY-POSTCHECK (self: {kind} {b['var']} {b['op']} {b['const']} at {b['file']}:{b['lineno']}; auto-suggest: FALSE-POSITIVE)"
            if kind == "self_invariant_assert" and re.search(
                r"_is_|is_valid|_valid_|_check", const
            ):
                return (f"DESIGN-INVARIANT (self: assert({const}({b['var']})) at "
                        f"{b['file']}:{b['lineno']}; predicate-style whitelist; "
                        f"auto-suggest: FALSE-POSITIVE)")
    if not call_sites:
        return "NO-CALL-SITES-FOUND (orphan? indirect call? macro?)"
    all_bounded = True
    any_length_arg = False
    for cs in call_sites:
        length_args = [a for a in cs.get("args", []) if a.get("length_like")]
        if not length_args:
            # no length-like arg here — can't auto-classify this site
            all_bounded = False
            continue
        any_length_arg = True
        site_bounded = False
        for la in length_args:
            for b in la.get("visible_bounds", []):
                cv = b.get("const_value")
                if cv is not None and cv <= 255:
                    site_bounded = True
                    break
                # numeric constants ≤ 255
                try:
                    n = int(b.get("const", ""))
                    if n <= 255:
                        site_bounded = True
                        break
                except (TypeError, ValueError):
                    pass
                # sizeof(...) we treat as "bound visible, human to confirm"
                if b.get("const", "").startswith("sizeof"):
                    site_bounded = True
                    break
            if site_bounded:
                break
        if not site_bounded:
            all_bounded = False
    if all_bounded and any_length_arg:
        return "BOUNDED-BY-CALLER (auto-suggest: FALSE-POSITIVE)"
    return "TRULY-UNBOUNDED-OR-UNKNOWN (human review required)"


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--func", required=True, help="Target function name")
    p.add_argument("--source", required=True, help="Source tree root")
    p.add_argument("--output", default="-", help="JSON output file or - for stdout")
    args = p.parse_args()

    if not os.path.isdir(args.source):
        sys.exit(f"ERROR: source dir not found: {args.source}")

    sites = find_call_sites(args.func, args.source)

    for cs in sites:
        raw_args = extract_args(cs["text"], args.func)
        cs["args"] = []
        for a in raw_args:
            entry = {"expr": a, "length_like": is_length_like(a), "visible_bounds": []}
            if entry["length_like"]:
                entry["visible_bounds"] = find_visible_bounds(
                    args.source, cs["file"], cs["line"], a
                )
            cs["args"].append(entry)

    self_bounds = find_target_self_bounds(args.func, args.source)
    verdict_suggestion = suggest_verdict(sites, self_bounds=self_bounds)

    result = {
        "func": args.func,
        "source_root": args.source,
        "call_site_count": len(sites),
        "call_sites": sites,
        "self_bounds": self_bounds,
        "auto_verdict_suggestion": verdict_suggestion,
        "notes": (
            "This tool surfaces, it does not decide. The human reviewer "
            "fills in CALLER-BOUNDS ANALYSIS in the disclosure draft. "
            "BOUNDED-BY-CALLER auto-suggest means every call site shows a "
            "length-like arg bounded by a small constant <= 255 in the "
            "immediate caller; verify the chain back to the trust boundary."
        ),
    }

    out_text = json.dumps(result, indent=2)
    if args.output == "-":
        print(out_text)
    else:
        with open(args.output, "w") as fp:
            fp.write(out_text)
        print(f"Wrote {args.output}: {len(sites)} call sites, verdict={verdict_suggestion}",
              file=sys.stderr)


if __name__ == "__main__":
    main()
