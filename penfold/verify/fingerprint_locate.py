#!/usr/bin/env python3
"""
fingerprint_locate.py — Mk II pipeline priority 2 tool.

Originally tools/03_verify/fingerprint_locate.py from the Security_Research
campaign, extracted 2026-05-26 for penfold v0.1.0.

Given a binary and a regex pattern (matched against the disassembly text),
walk backward to the enclosing function's entry address. This is the
function-locator that `frame_check.py` needs for stripped binaries where
the source-level loop has been inlined, vectorised, or otherwise reshaped
beyond direct grep recognition.

Strategy: run `objdump -d` on the binary, scan for lines matching the
pattern, then for each match walk backward to the nearest function-entry
marker. Supported markers:

  x86_64 (System V AMD64):
    - `endbr64` is the canonical CET function-entry marker on modern clang
      builds and appears once at function entry. Most reliable.
    - As a fallback: function header lines like
        `0000000000abcd00 <symbol>:`
      anchor the function entry.

  aarch64:
    - `paciasp` is the first instruction of every PAC-enabled function.
    - As a fallback: `stp x29, x30, [sp, #-N]!` (frame establish).

USAGE

  # Find any function containing a 0xff byte-store immediate:
  python3 fingerprint_locate.py /tmp/binary --arch x86_64 \\
      --pattern 'movb?\\s+\\$0xff,'

  # Find any function containing the LSA_PREFIXSIZE arithmetic shape:
  python3 fingerprint_locate.py /usr/sbin/ospf6d --arch aarch64 \\
      --pattern 'add\\s+x[0-9]+,\\s*x[0-9]+,\\s*#0x1f'

  # Combine with frame_check.py:
  ADDR=$(python3 fingerprint_locate.py /usr/sbin/ospf6d --arch x86_64 \\
      --pattern 'LSA-fingerprint-pattern' --first --addr-only)
  python3 frame_check.py /usr/sbin/ospf6d --arch x86_64 --addr $ADDR \\
      --buf-offset -80 --buf-size 16 --oob-size 16

OUTPUT

  Default: human-readable list of (function_addr, match_addr,
  match_line_excerpt) for every match.

  --first: return only the first match.
  --addr-only: print just the hex addresses (suitable for shell scripting).
  --json: structured JSON output for downstream tooling.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys


X86_ENTRY_MARKERS = (
    re.compile(r"\bendbr64\b"),
    # Fallback: bare push %rbp at the very start of a function (no endbr64
    # builds). Less reliable, used only if no endbr64 was seen.
)

AARCH64_ENTRY_MARKERS = (
    re.compile(r"\bpaciasp\b"),
    re.compile(r"\bstp\s+x29,\s*x30,\s*\[sp,\s*#-0x[0-9a-f]+\]!"),
)


def find_disasm_tool():
    for tool in ("llvm-objdump", "objdump"):
        if shutil.which(tool):
            return tool
    sys.exit("ERROR: neither llvm-objdump nor objdump in PATH")


def run_disasm(binary: str) -> str:
    tool = find_disasm_tool()
    try:
        return subprocess.check_output(
            [tool, "-d", "--no-show-raw-insn", binary],
            stderr=subprocess.STDOUT, text=True,
        )
    except subprocess.CalledProcessError as e:
        sys.exit(f"ERROR: disassembly failed: {e.output}")


def locate(disasm_text: str, pattern_regex: re.Pattern, entry_markers: tuple,
           max_scan_back: int = 4096) -> list:
    """Find all matches for pattern_regex, walking backward from each to
    the nearest entry marker. Returns a list of dicts."""
    lines = disasm_text.splitlines()
    # Pre-index: (lineno, addr_int_or_None) for each instruction line
    instr_lines = []
    for i, ln in enumerate(lines):
        m = re.match(r"^\s*([0-9a-f]+):", ln)
        addr = int(m.group(1), 16) if m else None
        instr_lines.append((i, addr, ln))

    # Also remember symbol-header lines for fallback
    sym_headers = {}
    for i, ln in enumerate(lines):
        m = re.match(r"^([0-9a-f]+)\s+<([^>]+)>:\s*$", ln)
        if m:
            sym_headers[i] = (int(m.group(1), 16), m.group(2))

    results = []
    for idx, (i, addr, ln) in enumerate(instr_lines):
        if addr is None:
            continue
        if not pattern_regex.search(ln):
            continue
        # Walk backward through instr_lines looking for an entry marker
        entry_addr = None
        entry_marker_kind = None
        scan_count = 0
        for j in range(idx, max(-1, idx - max_scan_back), -1):
            _, prev_addr, prev_ln = instr_lines[j]
            scan_count += 1
            if prev_addr is None:
                continue
            for marker in entry_markers:
                if marker.search(prev_ln):
                    entry_addr = prev_addr
                    entry_marker_kind = marker.pattern
                    break
            if entry_addr is not None:
                break
        # Fallback: nearest preceding symbol header
        if entry_addr is None:
            # Look back through sym_headers for the latest header at or
            # before our match line index
            preceding = [h for h in sym_headers.keys() if h <= i]
            if preceding:
                hdr_line = max(preceding)
                entry_addr = sym_headers[hdr_line][0]
                entry_marker_kind = f"sym-header:{sym_headers[hdr_line][1]}"
        if entry_addr is None:
            continue
        results.append({
            "function_addr": entry_addr,
            "match_addr": addr,
            "marker_kind": entry_marker_kind,
            "match_line": ln.strip(),
            "scan_distance": scan_count,
        })
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("binary")
    p.add_argument("--arch", required=True, choices=["x86_64", "aarch64"])
    p.add_argument("--pattern", required=True, help="Regex applied to objdump output lines")
    p.add_argument("--first", action="store_true", help="Return only the first match")
    p.add_argument("--addr-only", action="store_true", help="Print only function_addr (hex) per match")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--unique-functions", action="store_true",
                   help="Deduplicate so each function is reported once")
    args = p.parse_args()

    try:
        pattern_regex = re.compile(args.pattern)
    except re.error as e:
        sys.exit(f"ERROR: invalid regex: {e}")

    entry_markers = X86_ENTRY_MARKERS if args.arch == "x86_64" else AARCH64_ENTRY_MARKERS
    disasm_text = run_disasm(args.binary)
    results = locate(disasm_text, pattern_regex, entry_markers)

    if args.unique_functions:
        seen = set()
        deduped = []
        for r in results:
            if r["function_addr"] not in seen:
                seen.add(r["function_addr"])
                deduped.append(r)
        results = deduped

    if args.first:
        results = results[:1]

    if args.addr_only:
        for r in results:
            print(f"{r['function_addr']:x}")
        return

    if args.json:
        print(json.dumps(results, indent=2))
        return

    if not results:
        print("No matches.")
        return

    for r in results:
        print(f"function @ 0x{r['function_addr']:x}  match @ 0x{r['match_addr']:x}  "
              f"marker={r['marker_kind']}  scan={r['scan_distance']}")
        print(f"    {r['match_line']}")


if __name__ == "__main__":
    main()
