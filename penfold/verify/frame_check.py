#!/usr/bin/env python3
"""
frame_check.py — Mk II pipeline priority 1 tool.

Originally tools/03_verify/frame_check.py from the Security_Research campaign,
extracted 2026-05-26 for penfold v0.1.0. OpenBSD canary-aware (mov+xor+push at
[rbp-8]); contrast Linux glibc %fs:0x28.

Given a binary, a function locator (symbol name, RVA, or content fingerprint),
the buffer's frame offset, and the OOB write size, this tool emits the stack
frame layout and a verdict on whether the OOB can reach a control-flow-relevant
slot (saved FP, saved RIP/LR, stack canary) or whether it is absorbed by
compiler-inserted slack.

This is the deciding step per Paper 5 §3.2 — we did it manually 5+ times this
session (OSPF6D-003 amd64 Site-1, Site-4, arm64; LDPD-001; EIGRPD-001 primitive
characterisation). Each took 30–90 min. This tool collapses the mechanical
parts (objdump → prologue parse → offset arithmetic) so the human focuses on
judgement calls (function-id-from-fingerprint, OOB-end-vs-slot semantic).

USAGE

  # x86_64, symbol-bearing binary, named function, 16-byte OOB starting at
  # buffer at [rbp-80]:
  python3 frame_check.py /usr/sbin/ldpd \\
      --arch x86_64 --function ldp_applymask \\
      --buf-offset -80 --buf-size 16 --oob-size 16

  # aarch64, stripped binary, locate by fingerprint, OOB 16B into a buffer
  # at [sp+0x20]:
  python3 frame_check.py /usr/sbin/ospf6d \\
      --arch aarch64 --fingerprint 'add.*#0x1f' \\
      --buf-offset 0x20 --buf-size 16 --oob-size 16 --frame-ref sp

OUTPUT

  Machine-readable JSON to stdout, human-readable Markdown to stderr.
  Both contain: function entry, frame size, located slots (saved-FP, saved-LR/RIP,
  canary, callee-save spills), OOB end position, verdict.

VERDICTS

  - FRAME-DEFANGED-BY-SLACK    OOB ends short of any critical slot.
  - FRAME-DEFANGED-BY-CANARY   OOB end overlaps a canary slot (will SIGABRT).
  - FRAME-DEFANGED-BY-PAC      OOB end overlaps PAC-signed LR on arm64.
  - FRAME-VULNERABLE-FP        OOB end overlaps saved FP — caller-side primitive.
  - FRAME-VULNERABLE-RIP       OOB end overlaps saved RIP/LR not protected.
  - FRAME-VULNERABLE-SPILL     OOB end overlaps a callee-save spill subsequently dereferenced.
  - REQUIRES-LIVE-TEST         layout ambiguous, manual review needed.

The tool prefers under-claiming. REQUIRES-LIVE-TEST is the legitimate fallback.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from typing import Optional


# ----------------------------------------------------------------------------
# Disassembly backends
# ----------------------------------------------------------------------------

def find_disasm_tool():
    for tool in ("llvm-objdump", "objdump"):
        if shutil.which(tool):
            return tool
    sys.exit("ERROR: neither llvm-objdump nor objdump in PATH")


def disasm(binary: str, function_addr: Optional[int], function_name: Optional[str],
           window: int = 512) -> str:
    """Return raw disassembly text. If `function_addr` is given, disassemble
    a window starting at that address (useful for stripped binaries which
    have no per-function headers). If `function_name` is given, use
    --disassemble-symbols. Otherwise dump the whole binary's .text."""
    tool = find_disasm_tool()
    cmd = [tool, "-d", "--no-show-raw-insn"]
    if function_addr is not None:
        cmd += [f"--start-address=0x{function_addr:x}",
                f"--stop-address=0x{function_addr + window:x}"]
    elif function_name:
        cmd += ["--disassemble-symbols", function_name]
    cmd.append(binary)
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True)
    except subprocess.CalledProcessError as e:
        sys.exit(f"ERROR: disassembly failed: {e.output}")
    return out


def locate_by_fingerprint(binary: str, pattern: str) -> Optional[int]:
    """Run objdump on the whole binary, grep for the pattern, return the
    address of the *enclosing function* (i.e. walk back to the nearest
    function prologue marker)."""
    tool = find_disasm_tool()
    out = subprocess.check_output([tool, "-d", binary], text=True, stderr=subprocess.DEVNULL)
    regex = re.compile(pattern)
    last_func_addr = None
    for line in out.splitlines():
        # Symbol-bearing function headers look like:
        #   "0000000000abcd00 <function_name>:"
        m = re.match(r"^([0-9a-f]+)\s+<([^>]+)>:\s*$", line)
        if m:
            last_func_addr = int(m.group(1), 16)
            continue
        # Stripped binaries: function headers from llvm-objdump look like:
        #   "0000000000abcd00 <unknown>:"  OR just  "abcd00:"
        if regex.search(line):
            return last_func_addr
    return None


# ----------------------------------------------------------------------------
# Prologue parsers
# ----------------------------------------------------------------------------

@dataclass
class FrameLayout:
    arch: str
    function_addr: int
    function_name: Optional[str]
    frame_size: Optional[int]                       # bytes
    saved_fp_offset: Optional[int] = None           # from FP/SP base
    saved_ret_offset: Optional[int] = None          # saved RIP (x86) or LR (arm)
    canary_offset: Optional[int] = None
    pac_present: bool = False                       # arm64 paciasp seen
    canary_seen: bool = False                       # __stack_chk_guard or similar
    callee_save_offsets: dict = field(default_factory=dict)
    prologue_excerpt: str = ""
    notes: list = field(default_factory=list)


def parse_x86_64_prologue(disasm_text: str, function_addr: int) -> FrameLayout:
    """Parse the first ~30 instructions of a function. Identify two canary
    dialects:

    Linux/glibc TLS canary:
        mov  %fs:0x28, %rax
        mov  %rax, -0x8(%rbp)

    OpenBSD xor-with-retaddr canary (the dominant pattern in stock OpenBSD
    network daemons):
        mov  CONST(%rip), %r11      ; load __stack_chk_guard
        xor  (%rsp), %r11           ; mix in saved RIP from the call frame
        push %rbp                   ; establish FP (saved rbp at [rbp+0])
        mov  %rsp, %rbp
        push %r11                   ; the canary, now at [rbp-8]
        push %r15..%rbx             ; callee-save spills, each 8 bytes deeper
        sub  $0xXX, %rsp            ; locals area

    Frame model assumed:
        [rbp+8]   saved RIP
        [rbp+0]   saved rbp
        [rbp-8]   first callee-save push (canary on OpenBSD, or r12 on systems
                  without OpenBSD canary)
        [rbp-16], [rbp-24], ...  subsequent pushes in order
        [rbp-N]   locals (N = top-of-callee-saves + sub-rsp constant)
    """
    layout = FrameLayout(arch="x86_64", function_addr=function_addr, function_name=None, frame_size=None)
    lines = []
    # If disasm_text begins with the targeted address (the windowed disasm
    # path used by --addr), accept immediately. Otherwise wait for a function
    # header that matches `function_addr`.
    in_func = False
    insns_seen = 0
    saw_fp_setup = False        # mov %rsp,%rbp seen
    next_push_slot = -8         # where the next push will land
    obsd_canary_loaded = False  # mov ...(%rip),%r11 + xor (%rsp),%r11 sequence

    target_addr_str = f"{function_addr:x}"
    for ln in disasm_text.splitlines():
        # Match a function header (symbol or .text+offset on stripped binaries)
        m = re.match(r"^([0-9a-f]+)\s+<([^>]+)>:\s*$", ln)
        if m and int(m.group(1), 16) == function_addr:
            in_func = True
            layout.function_name = m.group(2)
            continue
        # Windowed-disasm entry: first instruction at our target address
        if not in_func:
            m2 = re.match(r"^\s*([0-9a-f]+):", ln)
            if m2 and int(m2.group(1), 16) == function_addr:
                in_func = True
                # leave function_name as None (stripped); fall through to process this instr
            else:
                continue
        if insns_seen >= 30 or re.search(r"\bretq?\b", ln):
            break
        if not re.match(r"^\s*[0-9a-f]+:", ln):
            continue
        insns_seen += 1
        lines.append(ln)

        # OpenBSD canary load step 1: mov CONST(%rip), %r11
        if re.search(r"mov\s+0x[0-9a-f]+\(%rip\),%r11", ln):
            layout.notes.append("OpenBSD canary load: mov ...(%rip),%r11")
            obsd_canary_loaded = True
            continue
        # OpenBSD canary load step 2: xor (%rsp), %r11
        if obsd_canary_loaded and re.search(r"xor\s+\(%rsp\),%r11", ln):
            layout.canary_seen = True
            layout.notes.append("OpenBSD canary mix: xor (%rsp),%r11 — XORs canary with saved RIP")
            continue

        # Linux glibc canary
        if re.search(r"mov\s+%fs:0x28,%rax", ln):
            layout.canary_seen = True
            continue
        m = re.search(r"mov\s+%rax,(-?)0x([0-9a-f]+)\(%(rbp|rsp)\)", ln)
        if m and layout.canary_seen and layout.canary_offset is None:
            sign = -1 if m.group(1) == "-" else 1
            layout.canary_offset = sign * int(m.group(2), 16)
            continue

        # FP setup: mov %rsp, %rbp
        if re.search(r"mov\s+%rsp,%rbp", ln):
            saw_fp_setup = True
            # saved rbp is at [rbp+0] in this frame model; subsequent pushes go
            # to [rbp-8], [rbp-16], etc.
            layout.saved_fp_offset = 0
            next_push_slot = -8
            continue

        # callee-save push %reg (after FP setup, the push lands at next_push_slot)
        m = re.search(r"push\s+%(r1[1-5]|r1[0-5]|r[8-9]|rbx|r11|r12|r13|r14|r15)\b", ln)
        if m and saw_fp_setup:
            reg = m.group(1)
            # Special-case: push %r11 immediately after OpenBSD canary mix is the canary
            if reg == "r11" and obsd_canary_loaded and layout.canary_offset is None:
                layout.canary_offset = next_push_slot
            else:
                layout.callee_save_offsets[reg] = next_push_slot
            next_push_slot -= 8
            continue

        # sub $0xXX, %rsp -- frame allocation for locals
        m = re.search(r"sub\s+\$0x([0-9a-f]+),%rsp", ln)
        if m and layout.frame_size is None:
            layout.frame_size = int(m.group(1), 16)
            continue

        # saved RIP is at [rbp+8] always (caller's call instruction)
        if saw_fp_setup and layout.saved_ret_offset is None:
            layout.saved_ret_offset = 8

    if layout.saved_ret_offset is None and saw_fp_setup:
        layout.saved_ret_offset = 8

    layout.prologue_excerpt = "\n".join(lines[:18])
    return layout


def parse_aarch64_prologue(disasm_text: str, function_addr: int) -> FrameLayout:
    """Identify:
        stp x29, x30, [sp, #-N]!     (establish frame, save FP+LR)
        stp xY, xZ, [sp, #+M]        (callee-save spills)
        paciasp                      (PAC sign LR — engaged before any save)
        adrp x?, __stack_chk_guard   (canary load)
        ldr  x?, [x?, #:lo12:__stack_chk_guard]
        str  x?, [sp, #+K]           (canary store)
    """
    layout = FrameLayout(arch="aarch64", function_addr=function_addr, function_name=None, frame_size=None)
    lines = []
    in_func = False
    insns_seen = 0

    for ln in disasm_text.splitlines():
        m = re.match(r"^([0-9a-f]+)\s+<([^>]+)>:\s*$", ln)
        if m and int(m.group(1), 16) == function_addr:
            in_func = True
            layout.function_name = m.group(2)
            continue
        if not in_func:
            m2 = re.match(r"^\s*([0-9a-f]+):", ln)
            if m2 and int(m2.group(1), 16) == function_addr:
                in_func = True
            else:
                continue
        if insns_seen >= 30 or re.search(r"\bret\b", ln):
            break
        if not re.match(r"^\s*[0-9a-f]+:", ln):
            continue
        insns_seen += 1
        lines.append(ln)

        if re.search(r"\bpaciasp\b", ln):
            layout.pac_present = True
            continue

        # stp x29, x30, [sp, #-N]!
        m = re.search(r"stp\s+x29,\s*x30,\s*\[sp,\s*#-0x([0-9a-f]+)\]!", ln)
        if m:
            n = int(m.group(1), 16)
            layout.frame_size = n
            # In this stp-with-writeback form, after writeback sp -= N.
            # x29 lands at sp (new top); x30 lands at sp+8.
            layout.saved_fp_offset = 0
            layout.saved_ret_offset = 8
            continue

        # stp x29, x30, [sp, #+M]   (separate-allocation form)
        m = re.search(r"stp\s+x29,\s*x30,\s*\[sp,\s*#0x([0-9a-f]+)\]", ln)
        if m:
            off = int(m.group(1), 16)
            layout.saved_fp_offset = off
            layout.saved_ret_offset = off + 8
            continue

        # stp xY, xZ, [sp, #+M]  callee-save spill (any pair)
        m = re.search(r"stp\s+x(\d+),\s*x(\d+),\s*\[sp,\s*#0x([0-9a-f]+)\]", ln)
        if m:
            rA, rB, off = m.group(1), m.group(2), int(m.group(3), 16)
            layout.callee_save_offsets[f"x{rA}"] = off
            layout.callee_save_offsets[f"x{rB}"] = off + 8
            continue

        if "__stack_chk_guard" in ln:
            layout.canary_seen = True
            continue

        # str x?, [sp, #+K] -- if canary load happened recently, this is the store
        m = re.search(r"str\s+x\d+,\s*\[sp,\s*#0x([0-9a-f]+)\]", ln)
        if m and layout.canary_seen and layout.canary_offset is None:
            layout.canary_offset = int(m.group(1), 16)
            continue

        # eor x?, x?, x30 -- the canary-mixed-with-x30 pattern (OpenBSD clang)
        if re.search(r"eor\s+x\d+,\s*x\d+,\s*x30", ln):
            layout.notes.append("Mixed-canary epilogue: eor with x30 detected — canary check engages PAC-signed LR.")

    layout.prologue_excerpt = "\n".join(lines[:15])
    return layout


# ----------------------------------------------------------------------------
# Verdict logic
# ----------------------------------------------------------------------------

@dataclass
class Verdict:
    classification: str
    confidence: str       # high | medium | low
    rationale: str
    oob_end: int
    distance_to_canary: Optional[int]
    distance_to_saved_ret: Optional[int]
    distance_to_saved_fp: Optional[int]


def compute_verdict(layout: FrameLayout, buf_offset: int, buf_size: int,
                    oob_size: int, frame_ref: str) -> Verdict:
    """Given the layout and the OOB parameters, classify reachability.

    buf_offset:  offset of the buffer start, signed, relative to frame_ref.
                 On x86_64 with frame_ref=rbp: typically negative (e.g. -80).
                 On aarch64 with frame_ref=sp: typically positive (e.g. 0x20).
    buf_size:    declared size of the destination buffer (bytes).
    oob_size:    how many bytes past buf+buf_size the write goes.
    frame_ref:   'rbp' or 'sp' — the base for offset arithmetic and slot positions.
    """

    # OOB end position relative to frame_ref:
    # For x86_64 with negative offsets, "end" is closer to 0 / less negative.
    if layout.arch == "x86_64":
        oob_end = buf_offset + buf_size + oob_size
    else:
        # aarch64: positive offsets from sp; end is higher
        oob_end = buf_offset + buf_size + oob_size

    def dist_to(target: Optional[int]) -> Optional[int]:
        if target is None:
            return None
        return target - oob_end

    d_canary = dist_to(layout.canary_offset)
    d_saved_ret = dist_to(layout.saved_ret_offset)
    d_saved_fp = dist_to(layout.saved_fp_offset)

    # Classification priority order — pick the first slot the OOB actually hits.
    def overlaps(slot: Optional[int], slot_size: int = 8) -> bool:
        if slot is None:
            return False
        if layout.arch == "x86_64":
            # OOB writes from buf+buf_size up to oob_end. Slot occupies [slot, slot+slot_size).
            oob_start = buf_offset + buf_size
            return slot < oob_end and oob_start < slot + slot_size
        else:
            oob_start = buf_offset + buf_size
            return slot < oob_end and oob_start < slot + slot_size

    if overlaps(layout.canary_offset):
        return Verdict(
            classification="FRAME-DEFANGED-BY-CANARY",
            confidence="high",
            rationale=f"OOB write reaches canary slot at offset {layout.canary_offset:+#x}. "
                      f"Stack-protector mismatch will SIGABRT on function return.",
            oob_end=oob_end,
            distance_to_canary=d_canary,
            distance_to_saved_ret=d_saved_ret,
            distance_to_saved_fp=d_saved_fp,
        )

    if layout.arch == "aarch64" and layout.pac_present and overlaps(layout.saved_ret_offset):
        return Verdict(
            classification="FRAME-DEFANGED-BY-PAC",
            confidence="high",
            rationale=f"OOB write reaches PAC-signed LR slot at offset {layout.saved_ret_offset:+#x}. "
                      f"`autiasp` on return will poison-tag the corrupted LR, causing translation fault.",
            oob_end=oob_end,
            distance_to_canary=d_canary,
            distance_to_saved_ret=d_saved_ret,
            distance_to_saved_fp=d_saved_fp,
        )

    if overlaps(layout.saved_ret_offset):
        return Verdict(
            classification="FRAME-VULNERABLE-RIP" if layout.arch == "x86_64" else "FRAME-VULNERABLE-LR",
            confidence="high",
            rationale=f"OOB write reaches saved return-address slot at offset {layout.saved_ret_offset:+#x} "
                      f"with no PAC / no canary intervening. Caller-return primitive likely.",
            oob_end=oob_end,
            distance_to_canary=d_canary,
            distance_to_saved_ret=d_saved_ret,
            distance_to_saved_fp=d_saved_fp,
        )

    if overlaps(layout.saved_fp_offset):
        return Verdict(
            classification="FRAME-VULNERABLE-FP",
            confidence="medium",
            rationale=f"OOB write reaches saved frame-pointer slot at offset {layout.saved_fp_offset:+#x}. "
                      f"Caller-side FP-relative dereference becomes an attacker-controlled write primitive "
                      f"(write-zero-where / write-what-where depending on caller).",
            oob_end=oob_end,
            distance_to_canary=d_canary,
            distance_to_saved_ret=d_saved_ret,
            distance_to_saved_fp=d_saved_fp,
        )

    # Otherwise: did the OOB stop short of any critical slot?
    critical_targets = [t for t in (layout.canary_offset, layout.saved_ret_offset, layout.saved_fp_offset) if t is not None]
    if critical_targets:
        nearest_critical_dist = min(t - oob_end for t in critical_targets if t > oob_end) if any(t > oob_end for t in critical_targets) else None
        if nearest_critical_dist is not None and nearest_critical_dist > 0:
            return Verdict(
                classification="FRAME-DEFANGED-BY-SLACK",
                confidence="medium",
                rationale=f"OOB write ends at offset {oob_end:+#x}; nearest critical slot is "
                          f"{nearest_critical_dist} bytes further. OOB lands in compiler slack / "
                          f"callee-save spills that may or may not be subsequently read — manual review "
                          f"of the function body to confirm no overwritten spill is dereferenced before "
                          f"return is the gold-standard final step.",
                oob_end=oob_end,
                distance_to_canary=d_canary,
                distance_to_saved_ret=d_saved_ret,
                distance_to_saved_fp=d_saved_fp,
            )

    return Verdict(
        classification="REQUIRES-LIVE-TEST",
        confidence="low",
        rationale="Insufficient prologue evidence to compute layout reliably (no frame-establishing "
                  "stp/sub-rsp/canary observed in first 30 instructions). Live test on the running "
                  "daemon is the only reliable next step.",
        oob_end=oob_end,
        distance_to_canary=d_canary,
        distance_to_saved_ret=d_saved_ret,
        distance_to_saved_fp=d_saved_fp,
    )


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("binary", help="Path to the binary to analyse")
    p.add_argument("--arch", required=True, choices=["x86_64", "aarch64"])
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--function", help="Function symbol name (if not stripped)")
    g.add_argument("--addr", help="Function entry address (hex, with or without 0x prefix)")
    g.add_argument("--fingerprint", help="Regex to grep for inside function body; tool walks back to the prologue")
    p.add_argument("--buf-offset", required=True, help="Buffer start offset from frame ref (e.g. -80 or 0x20)")
    p.add_argument("--buf-size", type=int, required=True, help="Buffer declared size in bytes (e.g. 16)")
    p.add_argument("--oob-size", type=int, required=True, help="OOB write size past buf+buf_size in bytes")
    p.add_argument("--frame-ref", default=None, choices=["rbp", "sp"], help="Frame reference (default: rbp for x86_64, sp for aarch64)")
    p.add_argument("--json", action="store_true", help="JSON-only output (default emits both Markdown to stderr and JSON to stdout)")
    args = p.parse_args()

    if args.frame_ref is None:
        args.frame_ref = "rbp" if args.arch == "x86_64" else "sp"

    # Resolve function address
    if args.addr:
        function_addr = int(args.addr, 16)
    elif args.fingerprint:
        function_addr = locate_by_fingerprint(args.binary, args.fingerprint)
        if function_addr is None:
            sys.exit(f"ERROR: fingerprint pattern not found in {args.binary}")
    else:
        # Function-name path: disassemble that symbol, the first line gives us the addr
        text = disasm(args.binary, None, args.function)
        m = re.search(r"^([0-9a-f]+)\s+<" + re.escape(args.function) + r">:\s*$", text, re.MULTILINE)
        if not m:
            sys.exit(f"ERROR: symbol {args.function} not found")
        function_addr = int(m.group(1), 16)

    # Disassemble starting at the function entry. Use --start-address window
    # for stripped binaries (which have no per-function headers). For
    # symbol-bearing binaries we can also pass function_addr to anchor the
    # window, since --disassemble-symbols + section headers would otherwise
    # need a separate code path.
    full_text = disasm(args.binary, function_addr, args.function)
    if args.arch == "x86_64":
        layout = parse_x86_64_prologue(full_text, function_addr)
    else:
        layout = parse_aarch64_prologue(full_text, function_addr)

    buf_offset = int(args.buf_offset, 16) if args.buf_offset.lower().startswith("0x") else int(args.buf_offset)
    verdict = compute_verdict(layout, buf_offset, args.buf_size, args.oob_size, args.frame_ref)

    # Output
    md = f"""# Frame Check Report

**Binary:** `{args.binary}`
**Arch:** {args.arch}
**Function:** {layout.function_name or '(unnamed)'} @ {hex(layout.function_addr)}
**Buffer:** {args.buf_size}B at offset {args.buf_offset} from {args.frame_ref}
**OOB:** {args.oob_size} bytes past buffer end

## Frame layout

- Frame size: {hex(layout.frame_size) if layout.frame_size else '(unknown)'}
- Saved FP:   {hex(layout.saved_fp_offset) if layout.saved_fp_offset is not None else '(none)'}
- Saved RET:  {hex(layout.saved_ret_offset) if layout.saved_ret_offset is not None else '(none)'}
- Canary:     {hex(layout.canary_offset) if layout.canary_offset is not None else '(none)'} (seen={layout.canary_seen})
- PAC:        {layout.pac_present}
- Callee-save spills: {layout.callee_save_offsets}

## OOB end

`{hex(verdict.oob_end)}`

## Distances

- to canary:    {verdict.distance_to_canary}
- to saved RET: {verdict.distance_to_saved_ret}
- to saved FP:  {verdict.distance_to_saved_fp}

## Verdict

**{verdict.classification}** (confidence: {verdict.confidence})

{verdict.rationale}

## Prologue excerpt

```
{layout.prologue_excerpt}
```

## Notes

{chr(10).join('- ' + n for n in layout.notes) if layout.notes else '(none)'}
"""

    if not args.json:
        print(md, file=sys.stderr)

    out = {
        "binary": args.binary,
        "arch": args.arch,
        "function_addr": layout.function_addr,
        "function_name": layout.function_name,
        "layout": asdict(layout),
        "verdict": asdict(verdict),
        "input": {
            "buf_offset": buf_offset,
            "buf_size": args.buf_size,
            "oob_size": args.oob_size,
            "frame_ref": args.frame_ref,
        },
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
