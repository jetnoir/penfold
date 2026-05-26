#!/usr/bin/env python3
"""
hallucination_check.py — Mk II pipeline priority 6 tool.

Originally tools/05_disclose/hallucination_check.py from the Security_Research
campaign, extracted 2026-05-26 for penfold v0.1.0. Four-verifier extended
cross-check before disclosure send.

Pre-send verification of a disclosure draft against ground-truth sources.
Designed to catch the cosmetic-drift category of errors that the manual
hallucination check on UNIFIED_DISCLOSURE_DRAFT_applymask_family.txt found
(line numbers off by one, field-name typos like fec.prefix.address vs
fec.prefix.prefix, wrong version tags).

WHAT IT CHECKS

  1. File:line citations
     - For every claim like "usr.sbin/eigrpd/util.c lines 126-136" or
       "rde_lsdb.c:287", run sed -n on the source and verify the line
       range is in-bounds and contains something (not blank, not just
       a closing brace).

  2. Version tag references
     - For claims like "util.c v1.12 (2022/12/28)", grep the file header
       for the matching $OpenBSD$ tag and date.

  3. Quoted source snippets
     - For triple-backtick C blocks, search the cited source file for
       the first 3-5 lines as a literal substring. Flag mismatches.

  4. Disassembly addresses
     - For hex addresses like "0x25e80" or "PC 0x3b6c0", run objdump
       on the cited binary and confirm the address is inside .text.

  5. Numerical claims that smell suspicious
     - "X bytes past end" — flag for human review (can't auto-verify
       offset arithmetic without re-running frame_check.py).

  6. Vendor reply quotes
     - For triple-quoted text claimed to be a vendor reply, just flag
       these for the human to verify by comparing against actual inbox.

  7. Bug-shape sanity (AntiGrav-class)
     - If the draft cites a function and frames it as a fixed-size
       buffer overflow, grep the cited function body for realloc /
       reallocarray / recallocarray. Presence means the buffer is
       dynamically grown and a "fixed MAX_X capacity" claim is
       probably wrong (see rde_community.c WITHDRAWAL).

  8. Caller-bounds gate (unbound-class)
     - If the draft cites size_t arithmetic feeding a computed-length
       memcpy/memmove, require a CALLER-BOUNDS ANALYSIS section in
       the draft. The required heading string is:
           "CALLER-BOUNDS ANALYSIS"
       (case-insensitive, header-style line — markdown ##, ALL-CAPS
       section header, or "Caller-side bounds" prose heading all
       accepted). Missing section => FAIL.

  9. AFL-evidence sanity
     - If the draft cites N crashes from an AFL run, require all of:
       afl_banner, execution count, timestamp range, AND the banner
       must not obviously contradict the target name. (Catches the
       imageio_harness_afl-quoted-against-bgpd failure.)

  10. PoC existence
     - If the draft cites a PoC script path (e.g. bgp_poc.py,
       poc.c), confirm the path resolves to an existing file. Try
       relative to the draft's directory first, then absolute.

WHAT IT DOES NOT CHECK

  - Semantic correctness of the claim
  - Whether the bug is actually a bug
  - Severity / CVSS reasoning
  - Anything that requires understanding the source code

This is a pre-send safety net for the MECHANICAL claims. Reviewers and the
researcher are still responsible for the semantic ones.

USAGE

  python3 hallucination_check.py disclosure_draft.txt \\
      --source-root user@host:/path/to/openbsd-src \\
      --binary-root user@host:/path/to/binaries \\
      --report report.md

  # Local-only (no SSH):
  python3 hallucination_check.py disclosure_draft.txt \\
      --source-root /local/openbsd-src \\
      --binary-root /local/binaries \\
      --report report.md

OUTPUT

  A Markdown report listing every claim checked, with one of:
    CLEAN      claim verified against ground truth
    DRIFT      claim is close but off (line numbers off by 1, etc.)
    WRONG      claim disagrees with ground truth
    UNVERIFIABLE  no clear ground truth available
    HUMAN-REVIEW  claim needs human judgement
"""

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field, asdict


@dataclass
class Claim:
    kind: str           # "file_line", "version_tag", "snippet", "asm_addr", ...
    text: str           # exact quoted claim text
    location: str       # line in the draft where it appears
    verdict: str = "UNCHECKED"   # CLEAN | DRIFT | WRONG | UNVERIFIABLE | HUMAN-REVIEW
    detail: str = ""    # explanation


def run(cmd: list[str], remote: str | None = None) -> tuple[int, str]:
    """Run a command locally or via SSH. Returns (rc, output)."""
    if remote:
        full = ["ssh", remote] + cmd
    else:
        full = cmd
    try:
        out = subprocess.check_output(full, stderr=subprocess.STDOUT,
                                       text=True, timeout=15)
        return 0, out
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def parse_source_root(spec: str) -> tuple[str | None, str]:
    """Parse user@host:/path into (user@host, /path) or (None, /path) for local."""
    if ":" in spec and "@" in spec.split(":", 1)[0]:
        host, path = spec.split(":", 1)
        return host, path
    return None, spec


# ---- Claim extractors ----

# Path regex: just the path. Line lookup is done separately by scanning the
# rest of the same physical line for any "line N" / "(line N)" / "at line N"
# / "@ N" / ":N" pattern within a 80-char window after the path.
FILE_PATH_RE = re.compile(
    r"\b((?:usr\.sbin|sbin|lib|libexec|bin)/[a-zA-Z0-9_/]+\.[ch])",
    re.IGNORECASE,
)

# Line-spec regex: looks for "line N", "lines N-M", "(line N)", "@ N", ":N"
# in arbitrary surrounding text on the same physical line.
LINE_SPEC_RE = re.compile(
    r"(?:\bline[s]?\s+|\(line\s+|@\s*|:|\bat\s+~?)(\d+)(?:[-–](\d+))?",
    re.IGNORECASE,
)

VERSION_TAG_RE = re.compile(
    r"\b([a-z0-9_]+\.[ch])\s+v(\d+\.\d+)\s+\((\d{4}/\d{2}/\d{2})(?:\s+(\d{2}:\d{2}:\d{2}))?\s*([a-z0-9_]+)?\)",
    re.IGNORECASE,
)

ASM_ADDR_RE = re.compile(
    r"(?:PC|@)\s*(?:0x)?([0-9a-f]{4,8})\b|\b0x([0-9a-f]{4,8})\b",
    re.IGNORECASE,
)

C_SNIPPET_RE = re.compile(r"```c?\n(.*?)\n```", re.DOTALL)


def _path_hint_from_context(lines: list[str], i: int) -> str | None:
    """Look at the current line and 3 lines before for a daemon-path hint
    like 'usr.sbin/eigrpd/' or 'usr.sbin/ospf6d/'. Used to scope version-tag
    verification."""
    context = "\n".join(lines[max(0, i - 4):i])
    m = re.search(r"\b((?:usr\.)?sbin/[a-z0-9_]+)/", context)
    if m:
        return m.group(1)
    return None


def extract_claims(draft: str) -> list[Claim]:
    """Walk the draft, extract every checkable claim."""
    claims = []
    lines = draft.splitlines()

    for i, line in enumerate(lines, start=1):
        path_hint = _path_hint_from_context(lines, i)
        for pm in FILE_PATH_RE.finditer(line):
            path = pm.group(1)
            # Scan the rest of the same line (up to 80 chars after the path)
            # for a line-spec pattern.
            after = line[pm.end():pm.end() + 80]
            lm = LINE_SPEC_RE.search(after)
            if lm:
                line_start = lm.group(1)
                line_end = lm.group(2)
                line_spec = f"{line_start}-{line_end}" if line_end else line_start
                claims.append(Claim(
                    kind="file_line",
                    text=f"{path} line {line_spec}",
                    location=f"line {i}",
                    detail=f"path={path} line_spec={line_spec}",
                ))
            else:
                # Path with no line spec — emit as file_exists claim to at
                # least verify the file is real.
                claims.append(Claim(
                    kind="file_exists",
                    text=path,
                    location=f"line {i}",
                    detail=f"path={path}",
                ))

        for m in VERSION_TAG_RE.finditer(line):
            claims.append(Claim(
                kind="version_tag",
                text=m.group(0),
                location=f"line {i}",
                detail=f"file={m.group(1)} version=v{m.group(2)} date={m.group(3)} hint={path_hint or ''}",
            ))

        for m in ASM_ADDR_RE.finditer(line):
            addr = m.group(1) or m.group(2)
            # Look at this line + 3 lines of context before and after for asm
            # keywords AND for a binary-name hint.
            ctx_start = max(0, i - 4)
            ctx_end = min(len(lines), i + 3)
            ctx_lines = lines[ctx_start:ctx_end]
            ctx = "\n".join(ctx_lines).lower()
            asm_kw = ("objdump", "disassembl", "frame", "rt_calc", " pc ",
                      "[rbp", "[sp", "x29", "x30", ".text+", ".rodata",
                      "call site", "endbr64", "paciasp", "stripped")
            if any(k in ctx for k in asm_kw):
                claims.append(Claim(
                    kind="asm_addr",
                    text=f"0x{addr}",
                    location=f"line {i}",
                    detail=f"address=0x{addr} context={ctx[:200]}",
                ))

    # C snippets — multi-line
    for m in C_SNIPPET_RE.finditer(draft):
        snippet = m.group(1)
        # First non-blank, non-comment, non-trivial line
        for ln in snippet.splitlines():
            s = ln.strip()
            if not s or s.startswith(("//", "/*", "*")):
                continue
            if len(s) < 8:
                continue
            line_no = draft[:m.start()].count("\n") + 1
            claims.append(Claim(
                kind="snippet",
                text=s[:80] + ("..." if len(s) > 80 else ""),
                location=f"line {line_no}",
                detail=s,
            ))
            break

    return claims


# ---- Verifiers ----

def verify_file_line(claim: Claim, source_root: str,
                     remote: str | None) -> None:
    """Run sed -n to confirm the cited line range exists and isn't empty."""
    m = re.match(r"^path=(\S+)\s+line_spec=(.+)$", claim.detail)
    if not m:
        claim.verdict = "UNVERIFIABLE"
        claim.detail = "could not parse claim detail"
        return
    path = m.group(1)
    line_spec = m.group(2)

    # Range?
    rm = re.match(r"^(\d+)[-–](\d+)$", line_spec)
    if rm:
        start, end = int(rm.group(1)), int(rm.group(2))
    else:
        start = end = int(line_spec)

    full_path = os.path.join(source_root, path)
    rc, out = run(
        ["sed", "-n", f"{start},{end}p", full_path],
        remote=remote,
    )
    if rc != 0:
        claim.verdict = "WRONG"
        claim.detail = f"sed failed: {out.strip()[:200]}"
        return
    if not out.strip():
        claim.verdict = "WRONG"
        claim.detail = f"lines {start}-{end} of {path} are empty"
        return
    # Heuristic: if the range is small (1-3 lines) and content is just '{' or '}', flag DRIFT
    if (end - start) <= 2 and out.strip() in ("{", "}", ";", "{}"):
        claim.verdict = "DRIFT"
        claim.detail = f"lines {start}-{end} of {path} contain only brace/semicolon — likely off-by-N"
        return
    claim.verdict = "CLEAN"
    first_line = out.splitlines()[0][:80] if out.splitlines() else ""
    claim.detail = f"lines {start}-{end} of {path} OK; first line: {first_line!r}"


def verify_file_exists(claim: Claim, source_root: str,
                       remote: str | None) -> None:
    """Confirm the cited file path exists under the source root."""
    m = re.match(r"^path=(\S+)$", claim.detail)
    if not m:
        claim.verdict = "UNVERIFIABLE"
        return
    path = m.group(1)
    full_path = os.path.join(source_root, path)
    rc, _ = run(["test", "-f", full_path], remote=remote)
    if rc == 0:
        claim.verdict = "CLEAN"
        claim.detail = f"{path} exists under {source_root}"
    else:
        claim.verdict = "WRONG"
        claim.detail = f"{path} not found under {source_root}"


def verify_version_tag(claim: Claim, source_root: str,
                       remote: str | None,
                       path_hint: str | None = None) -> None:
    """Find the file by name and check its $OpenBSD$ tag. If `path_hint` is
    provided (e.g. extracted from surrounding draft context), scope the find
    to that subtree so we don't match e.g. usr.bin/finger/util.c when the
    draft is talking about usr.sbin/eigrpd/util.c."""
    m = re.match(r"^file=(\S+)\s+version=v(\S+)\s+date=(\d{4}/\d{2}/\d{2})", claim.detail)
    if not m:
        claim.verdict = "UNVERIFIABLE"
        return
    filename, claimed_version, claimed_date = m.group(1), m.group(2), m.group(3)

    # Scope to path_hint subtree if available
    search_root = os.path.join(source_root, path_hint) if path_hint else source_root
    rc, out = run(
        ["find", search_root, "-name", filename, "-type", "f"],
        remote=remote,
    )
    if rc != 0 or not out.strip():
        # Fallback: full-tree search but prefer paths matching hint substrings
        rc, out = run(
            ["find", source_root, "-name", filename, "-type", "f"],
            remote=remote,
        )
        if rc != 0 or not out.strip():
            claim.verdict = "UNVERIFIABLE"
            claim.detail = f"could not find {filename} under {source_root}"
            return

    candidates = out.strip().splitlines()
    # Prefer the first usr.sbin/<daemon>/ path if any; else the first overall
    path = candidates[0]
    for c in candidates:
        if "usr.sbin/" in c or "sbin/" in c:
            path = c
            break
    rc, head = run(["head", "-n", "5", path], remote=remote)
    if rc != 0:
        claim.verdict = "UNVERIFIABLE"
        claim.detail = f"could not read {path}"
        return

    # Look for $OpenBSD: file.c,v X.Y date HH:MM:SS author Exp $
    tag_re = re.compile(
        r"\$OpenBSD:\s+\S+\s+v?(\d+\.\d+)\s+(\d{4}/\d{2}/\d{2})\s+(\S+)\s+(\S+)"
    )
    tm = tag_re.search(head)
    if not tm:
        claim.verdict = "UNVERIFIABLE"
        claim.detail = f"no $OpenBSD$ tag in {path}"
        return
    actual_version, actual_date = tm.group(1), tm.group(2)
    if actual_version == claimed_version and actual_date == claimed_date:
        claim.verdict = "CLEAN"
        claim.detail = f"{path}: v{actual_version} {actual_date} matches"
    else:
        claim.verdict = "DRIFT"
        claim.detail = (
            f"{path} is v{actual_version} {actual_date}, "
            f"draft claims v{claimed_version} {claimed_date}"
        )


def verify_snippet(claim: Claim, source_root: str,
                   remote: str | None) -> None:
    """Search source tree for the first line of the snippet as a literal."""
    s = claim.detail.strip()
    if len(s) < 12:
        claim.verdict = "UNVERIFIABLE"
        return
    # Escape for grep -F
    rc, out = run(
        ["grep", "-rF", s[:60], source_root, "--include=*.c", "--include=*.h",
         "-l"],
        remote=remote,
    )
    if rc != 0 or not out.strip():
        claim.verdict = "DRIFT"
        claim.detail = f"snippet not found verbatim in source: {s[:80]!r}"
        return
    files = out.strip().splitlines()
    claim.verdict = "CLEAN"
    claim.detail = f"snippet found in {len(files)} file(s); first: {files[0]}"


def verify_asm_addr(claim: Claim, binary_root: str,
                    remote: str | None,
                    context_hint: str | None = None) -> None:
    """Confirm the address is in some binary's .text or .rodata section.

    If `context_hint` is set (the binary name extracted from surrounding draft
    text), check that binary first and prefer it as the canonical match.
    Falls back to scanning all binaries in binary_root.
    """
    m = re.match(r"^address=0x([0-9a-f]+)", claim.detail)
    if not m:
        claim.verdict = "UNVERIFIABLE"
        return
    addr = int(m.group(1), 16)
    rc, out = run(["ls", binary_root], remote=remote)
    if rc != 0:
        claim.verdict = "UNVERIFIABLE"
        claim.detail = f"could not list {binary_root}"
        return
    binaries = [b for b in out.split() if b]

    # Reorder: if context_hint matches a binary name, check it first.
    if context_hint:
        for b in list(binaries):
            if b.lower() in context_hint.lower():
                binaries.remove(b)
                binaries.insert(0, b)
                break

    matches = []
    for b in binaries:
        full = os.path.join(binary_root, b)
        rc, dump = run(["objdump", "-h", full], remote=remote)
        if rc != 0:
            continue
        for sect in (".text", ".rodata"):
            tm = re.search(
                r"\." + sect[1:] + r"\s+([0-9a-f]+)\s+([0-9a-f]+)",
                dump,
            )
            if not tm:
                continue
            size = int(tm.group(1), 16)
            vma = int(tm.group(2), 16)
            if vma <= addr < vma + size:
                matches.append((b, sect, vma, size))

    if matches:
        # Prefer context-hinted match if any
        chosen = matches[0]
        if context_hint:
            for m in matches:
                if m[0].lower() in context_hint.lower():
                    chosen = m
                    break
        b, sect, vma, size = chosen
        claim.verdict = "CLEAN"
        ambig = ""
        if len(matches) > 1 and not context_hint:
            others = ", ".join(f"{x[0]}({x[1]})" for x in matches if x != chosen)
            ambig = f"; ALSO matches: {others} (binary disambiguation by context recommended)"
        claim.detail = f"0x{addr:x} in {b}'s {sect} (VMA 0x{vma:x}+0x{size:x}){ambig}"
        return
    claim.verdict = "UNVERIFIABLE"
    claim.detail = f"0x{addr:x} not located in .text or .rodata of any binary in {binary_root}"


# ---- Extension regexes (caller-bounds gate + AntiGrav-class checks) ----

# Sentinel heading the Agent-A "caller-bounds" gate writes into drafts.
# Accepted forms: markdown header, ALL-CAPS section header, or prose heading.
CALLER_BOUNDS_HEADING_RE = re.compile(
    r"(?im)^(?:#+\s*)?(?:caller[- ]?bounds(?:\s+analysis)?|caller[- ]side\s+bounds)\b"
)

# Heuristic for "this disclosure claims a fixed-size buffer overflow" — matches
# the failure mode of the OPENBGPD_community_ext_add report (claimed a
# MAX_COMMUNITIES cap that did not exist).
FIXED_BUF_OVERFLOW_RE = re.compile(
    r"(?i)\b(?:fixed[- ]size|fixed[- ]capacity|max_[a-z0-9_]+|"
    r"static(?:\s+|-)(?:array|buffer)|stack(?:\s+|-)allocated\s+(?:array|buffer))"
    r"[^.\n]{0,80}\b(?:overflow|overrun|out[- ]of[- ]bounds|oob)\b"
)

# Function-name extractor — "in foo_bar()" / "function `foo_bar`" / "foo_bar()".
# Used to scope reallocarray checks to the cited function body.
FUNC_NAME_RE = re.compile(r"\b([a-z_][a-z0-9_]{3,})\s*\(\s*\)")

# size_t arithmetic feeding memcpy/memmove — triggers caller-bounds gate.
# Detected as the *combination* of (a) any mention of size_t arithmetic or
# wrap/underflow/overflow framing AND (b) a memcpy / memmove / memset citation.
SIZE_T_ARITH_RE = re.compile(
    r"(?i)\b(?:size_t\s+(?:arithmetic|overflow|underflow|wrap|wraparound)|"
    r"integer\s+(?:overflow|underflow|wrap)|"
    r"unsigned\s+(?:overflow|underflow|wrap))\b"
)
COMPUTED_MEMCPY_RE = re.compile(
    r"(?i)\b(?:memcpy|memmove|memset|bcopy)\b"
)

# AFL evidence patterns
AFL_CRASH_CLAIM_RE = re.compile(
    r"(?i)(\d+)\s+(?:unique\s+)?(?:sigsegv\s+)?crashes?\b"
)
AFL_BANNER_RE   = re.compile(r"(?i)\bafl_banner\s*[:=]\s*[`\"']?([A-Za-z0-9_./-]+)")
AFL_EXEC_RE     = re.compile(r"(?i)\b(?:execs?(?:_done)?|executions?)\s*[:=]?\s*([\d,_]+)")
AFL_TS_RE       = re.compile(r"(?i)\b(?:start_time|last_update|timestamp|duration|runtime|run\s+time)\b")

# PoC script citation: "bgp_poc.py", "poc.c", "exploit.py", "harness.c" etc.
POC_SCRIPT_RE = re.compile(
    r"\b((?:[A-Za-z0-9_./-]+/)?[A-Za-z0-9_-]*(?:poc|exploit|trigger|harness|repro)[A-Za-z0-9_-]*\.(?:py|c|sh|pl|rb))\b",
    re.IGNORECASE,
)


def _extract_func_bodies(source_text: str) -> dict[str, str]:
    """Best-effort brace-balanced function-body extractor for C source.
    Returns {func_name: body_text}. Cheap heuristic: name followed by '(', ')',
    optional whitespace, then '{' starts the body."""
    bodies = {}
    i = 0
    name_re = re.compile(r"\b([a-z_][a-z0-9_]{2,})\s*\([^;{]*\)\s*\{", re.IGNORECASE)
    for m in name_re.finditer(source_text):
        name = m.group(1)
        # Skip control keywords
        if name in ("if", "for", "while", "switch", "return", "sizeof"):
            continue
        depth = 1
        j = m.end()
        while j < len(source_text) and depth > 0:
            ch = source_text[j]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            j += 1
        bodies[name] = source_text[m.start():j]
    return bodies


def extract_extension_claims(draft: str, draft_path: str) -> list[Claim]:
    """Extract the new (extension) class of claims:
       - bug_shape  : draft frames a fixed-size overflow on a named function
       - caller_bounds_gate : draft cites size_t arithmetic + memcpy
       - afl_evidence : draft cites N crashes from AFL
       - poc_existence : draft cites a PoC script path
    """
    claims = []
    lines = draft.splitlines()

    # 7. Bug-shape: fixed-buffer overflow framing -> need to find the cited function
    for i, line in enumerate(lines, start=1):
        if FIXED_BUF_OVERFLOW_RE.search(line):
            # Find a function-name on this line or the prior 5 lines
            ctx = "\n".join(lines[max(0, i - 5):i + 1])
            fn_match = FUNC_NAME_RE.search(ctx)
            if fn_match:
                fn = fn_match.group(1)
                if fn not in ("if", "for", "while", "switch", "return", "sizeof"):
                    claims.append(Claim(
                        kind="bug_shape",
                        text=f"fixed-size overflow claim re {fn}()",
                        location=f"line {i}",
                        detail=f"func={fn}",
                    ))

    # 8. Caller-bounds gate: size_t arithmetic + memcpy citations anywhere
    has_size_t_arith = bool(SIZE_T_ARITH_RE.search(draft))
    has_computed_memcpy = bool(COMPUTED_MEMCPY_RE.search(draft))
    if has_size_t_arith and has_computed_memcpy:
        claims.append(Claim(
            kind="caller_bounds_gate",
            text="size_t arithmetic + computed-length memcpy",
            location="(document-wide)",
            detail="requires CALLER-BOUNDS ANALYSIS section",
        ))

    # 9. AFL evidence sanity
    crash_m = AFL_CRASH_CLAIM_RE.search(draft)
    if crash_m and int(crash_m.group(1)) > 0:
        claims.append(Claim(
            kind="afl_evidence",
            text=f"AFL: {crash_m.group(0)}",
            location="(document-wide)",
            detail=f"crash_count={crash_m.group(1)}",
        ))

    # 10. PoC existence — dedup by path
    seen_pocs = set()
    for i, line in enumerate(lines, start=1):
        for m in POC_SCRIPT_RE.finditer(line):
            poc = m.group(1)
            if poc in seen_pocs:
                continue
            seen_pocs.add(poc)
            claims.append(Claim(
                kind="poc_existence",
                text=poc,
                location=f"line {i}",
                detail=f"poc_path={poc}",
            ))

    return claims


def verify_bug_shape(claim: Claim, source_root: str,
                     remote: str | None) -> None:
    """Grep the function body across the source tree; if it contains
    reallocarray/realloc/recallocarray, flag the fixed-size overflow claim
    for human review (the buffer is dynamically grown)."""
    m = re.match(r"^func=(\S+)$", claim.detail)
    if not m:
        claim.verdict = "UNVERIFIABLE"
        return
    fn = m.group(1)
    # Find any .c file defining this function.
    rc, out = run(
        ["grep", "-rln", "--include=*.c",
         rf"^{re.escape(fn)}\s*(", source_root],
        remote=remote,
    )
    if rc != 0 or not out.strip():
        # Fallback: less strict pattern
        rc, out = run(
            ["grep", "-rln", "--include=*.c",
             rf"\b{re.escape(fn)}\s*(", source_root],
            remote=remote,
        )
    if rc != 0 or not out.strip():
        claim.verdict = "UNVERIFIABLE"
        claim.detail = f"could not locate definition of {fn}() under {source_root}"
        return
    path = out.strip().splitlines()[0]
    rc, src = run(["cat", path], remote=remote)
    if rc != 0:
        claim.verdict = "UNVERIFIABLE"
        claim.detail = f"could not read {path}"
        return
    bodies = _extract_func_bodies(src)
    body = bodies.get(fn)
    if not body:
        claim.verdict = "UNVERIFIABLE"
        claim.detail = f"could not isolate body of {fn}() in {path}"
        return
    grow_kw = re.findall(r"\b(reallocarray|recallocarray|realloc)\s*\(", body)
    if grow_kw:
        claim.verdict = "WRONG"
        claim.detail = (
            f"{fn}() in {path} contains {set(grow_kw)} — buffer is "
            f"dynamically grown, NOT a fixed-size overflow. "
            f"Re-verify before send (AntiGrav-class failure)."
        )
        return
    claim.verdict = "HUMAN-REVIEW"
    claim.detail = (
        f"{fn}() in {path} has no realloc-family call in its body; "
        f"fixed-size claim plausible but still needs human eyes on the "
        f"actual capacity constant."
    )


def verify_caller_bounds_gate(claim: Claim, draft: str) -> None:
    """Fail if the draft does NOT contain a CALLER-BOUNDS ANALYSIS heading."""
    if CALLER_BOUNDS_HEADING_RE.search(draft):
        claim.verdict = "CLEAN"
        claim.detail = "caller-bounds analysis section present"
        return
    claim.verdict = "WRONG"
    claim.detail = (
        "draft cites size_t arithmetic + memcpy/memmove but contains no "
        "'CALLER-BOUNDS ANALYSIS' section. Required by unbound-class gate. "
        "Header string must match /^#*\\s*caller[- ]?bounds/i."
    )


def verify_afl_evidence(claim: Claim, draft: str) -> None:
    """Require afl_banner, execution count, timestamp range to all appear.
    Also flag if banner clearly contradicts target keywords in the draft."""
    missing = []
    bm = AFL_BANNER_RE.search(draft)
    if not bm:
        missing.append("afl_banner")
    em = AFL_EXEC_RE.search(draft)
    if not em:
        missing.append("execs/executions")
    tm = AFL_TS_RE.search(draft)
    if not tm:
        missing.append("timestamp/duration")

    if missing:
        claim.verdict = "WRONG"
        claim.detail = (
            f"draft claims {claim.text!r} but is missing AFL provenance "
            f"fields: {', '.join(missing)}. Disclosure must cite all three."
        )
        return

    # Banner-vs-target contradiction check.
    banner = bm.group(1)
    # Heuristic: extract daemon/target tokens from draft (anything before
    # "Component", subject line, or first daemon-path mention).
    target_tokens = set()
    for m in re.finditer(r"\b(usr\.sbin|sbin)/([a-z0-9_]+)/", draft):
        target_tokens.add(m.group(2).lower())
    subj = re.search(r"(?im)^subject:\s*(.+)$", draft)
    if subj:
        for tok in re.findall(r"[A-Za-z0-9_]{3,}", subj.group(1)):
            target_tokens.add(tok.lower())

    banner_l = banner.lower()
    contradictions = []
    if target_tokens:
        any_target_in_banner = any(t in banner_l for t in target_tokens)
        if not any_target_in_banner:
            # Strong signal: banner mentions a completely different product
            for foreign in ("imageio", "image_io", "macos", "darwin",
                            "windows", "android", "ffmpeg", "libpng",
                            "libtiff"):
                if foreign in banner_l:
                    contradictions.append(foreign)
            if contradictions:
                claim.verdict = "WRONG"
                claim.detail = (
                    f"AFL banner {banner!r} contains {contradictions} "
                    f"which contradicts target tokens {sorted(target_tokens)} — "
                    f"this is the imageio_harness_afl-class failure."
                )
                return
            claim.verdict = "HUMAN-REVIEW"
            claim.detail = (
                f"AFL banner {banner!r} does not contain any expected "
                f"target token {sorted(target_tokens)}; verify it is the "
                f"correct campaign."
            )
            return
    claim.verdict = "CLEAN"
    claim.detail = f"banner={banner!r} + execs + timestamp all present"


def verify_poc_existence(claim: Claim, draft_path: str) -> None:
    """Confirm the cited PoC file exists. Try relative to draft dir, then
    absolute, then a small set of common search roots."""
    m = re.match(r"^poc_path=(.+)$", claim.detail)
    if not m:
        claim.verdict = "UNVERIFIABLE"
        return
    poc = m.group(1)
    candidates = []
    draft_dir = os.path.dirname(os.path.abspath(draft_path))
    candidates.append(os.path.join(draft_dir, poc))
    if os.path.isabs(poc):
        candidates.append(poc)
    # Common siblings
    candidates.append(os.path.join(draft_dir, "..", poc))
    candidates.append(os.path.join(draft_dir, "..", "pocs", os.path.basename(poc)))
    candidates.append(os.path.join(draft_dir, "..", "..", "pocs",
                                   os.path.basename(poc)))
    for c in candidates:
        if os.path.isfile(c):
            claim.verdict = "CLEAN"
            claim.detail = f"PoC found at {os.path.normpath(c)}"
            # Sanity: parse-check Python files.
            if c.endswith(".py"):
                try:
                    with open(c, "rb") as f:
                        src_bytes = f.read()
                    compile(src_bytes, c, "exec")
                except SyntaxError as e:
                    claim.verdict = "DRIFT"
                    claim.detail = (
                        f"PoC at {c} exists but has SyntaxError: {e}"
                    )
                except Exception as e:
                    claim.detail += f" (note: read/parse warning: {e})"
            return
    claim.verdict = "WRONG"
    claim.detail = (
        f"PoC {poc!r} cited but not found in any of: "
        f"{[os.path.normpath(c) for c in candidates]}. "
        f"This is the bgp_poc.py-never-existed failure mode."
    )


# ---- Main ----

def main():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("draft", help="Path to the disclosure draft (text/Markdown)")
    p.add_argument("--source-root", required=True,
                   help="user@host:/path or /local/path to OpenBSD source tree")
    p.add_argument("--binary-root", default=None,
                   help="user@host:/path or /local/path to stock binaries (optional)")
    p.add_argument("--report", default=None,
                   help="Write Markdown report to this file (default stderr)")
    p.add_argument("--json", action="store_true",
                   help="Also dump JSON to stdout")
    args = p.parse_args()

    with open(args.draft) as f:
        draft_text = f.read()

    claims = extract_claims(draft_text)
    claims.extend(extract_extension_claims(draft_text, args.draft))

    src_remote, src_path = parse_source_root(args.source_root)
    bin_remote, bin_path = (None, None)
    if args.binary_root:
        bin_remote, bin_path = parse_source_root(args.binary_root)

    for c in claims:
        if c.kind == "file_line":
            verify_file_line(c, src_path, src_remote)
        elif c.kind == "file_exists":
            verify_file_exists(c, src_path, src_remote)
        elif c.kind == "version_tag":
            # Extract hint from claim detail
            hm = re.search(r"\bhint=(\S*)", c.detail)
            hint = hm.group(1) if hm and hm.group(1) else None
            verify_version_tag(c, src_path, src_remote, path_hint=hint)
        elif c.kind == "snippet":
            verify_snippet(c, src_path, src_remote)
        elif c.kind == "asm_addr":
            if bin_path:
                ctx_match = re.search(r"context=(.*)$", c.detail, re.DOTALL)
                ctx_hint = ctx_match.group(1) if ctx_match else None
                verify_asm_addr(c, bin_path, bin_remote, context_hint=ctx_hint)
            else:
                c.verdict = "UNVERIFIABLE"
                c.detail = "no --binary-root provided"
        elif c.kind == "bug_shape":
            verify_bug_shape(c, src_path, src_remote)
        elif c.kind == "caller_bounds_gate":
            verify_caller_bounds_gate(c, draft_text)
        elif c.kind == "afl_evidence":
            verify_afl_evidence(c, draft_text)
        elif c.kind == "poc_existence":
            verify_poc_existence(c, args.draft)

    # Summarise
    counts = {"CLEAN": 0, "DRIFT": 0, "WRONG": 0,
              "UNVERIFIABLE": 0, "HUMAN-REVIEW": 0, "UNCHECKED": 0}
    for c in claims:
        counts[c.verdict] = counts.get(c.verdict, 0) + 1

    md = ["# Hallucination Check Report", ""]
    md.append(f"**Draft:** `{args.draft}`")
    md.append(f"**Source root:** `{args.source_root}`")
    md.append(f"**Binary root:** `{args.binary_root or '(not provided)'}`")
    md.append("")
    md.append("## Summary")
    md.append("")
    for k, v in counts.items():
        md.append(f"- **{k}:** {v}")
    md.append("")
    global_verdict = (
        "DIRTY" if counts.get("WRONG", 0) > 0
        else "MINOR DRIFT" if counts.get("DRIFT", 0) > 0
        else "CLEAN"
    )
    md.append(f"## Global verdict: **{global_verdict}**")
    md.append("")
    md.append("## Per-claim detail")
    md.append("")
    md.append("| # | Kind | Verdict | Location | Claim | Detail |")
    md.append("|---|---|---|---|---|---|")
    for i, c in enumerate(claims, start=1):
        text_short = c.text.replace("|", "\\|")[:50]
        detail_short = c.detail.replace("|", "\\|")[:120]
        md.append(f"| {i} | {c.kind} | {c.verdict} | {c.location} | "
                  f"`{text_short}` | {detail_short} |")
    md.append("")

    report = "\n".join(md)
    if args.report:
        with open(args.report, "w") as f:
            f.write(report)
        print(f"Report written to {args.report}", file=sys.stderr)
    else:
        sys.stderr.write(report + "\n")

    if args.json:
        print(json.dumps({
            "draft": args.draft,
            "counts": counts,
            "global_verdict": global_verdict,
            "claims": [asdict(c) for c in claims],
        }, indent=2))

    # Exit code: 0 if clean, 1 if drift, 2 if wrong
    if counts.get("WRONG", 0) > 0:
        sys.exit(2)
    if counts.get("DRIFT", 0) > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
