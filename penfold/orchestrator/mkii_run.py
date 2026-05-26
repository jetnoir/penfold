#!/usr/bin/env python3
"""
mkii_run.py — Mk II pipeline priority 7 tool.

Originally tools/mkii_run.py from the Security_Research campaign,
extracted 2026-05-26 for penfold v0.1.0.

Orchestrator. Chains the five upstream tools through a single config-driven
workflow with intermediate verdict gates. Each step's output drives the next
step's inputs; failures at any stage stop the pipeline cleanly.

Pipeline:
                     ┌─ SCREEN ─┐
                     │  ranker  │   (Paper 1 / tmp/rmt_score.py)
                     └────┬─────┘
                          ▼
              top-N candidate functions
                          │
                          ▼
                  HUMAN AUDIT (manual)
                          │
                          ▼          (researcher picks top-1)
                ┌─ HARNESS GEN ─┐
                │  harness_gen   │   (P3)
                └──────┬─────────┘
                       ▼
              skeleton *_verify.c
                       │
                       ▼          (researcher fills TODOs, builds, runs ASAN)
                ┌─ ASAN ──────┐
                │   manual    │
                └──────┬──────┘
                       │
                       ├── ASAN clean ──► STOP: no defect
                       │
                       ▼ (ASAN positive)
                ┌─ FRAME CHECK ───┐
                │  frame_check.py │   (P1, with fingerprint_locate P2)
                └──────┬──────────┘
                       │
                       ├── DEFANGED ──► hardening-class note path
                       │
                       ▼ (VULNERABLE)
                ┌─ LIVE TEST ────┐
                │  bsd_pwn-based │   (P4)
                └──────┬─────────┘
                       │
                       ├── live-negative ──► hardening-class note path
                       │
                       ▼ (live-confirmed)
                ┌─ DISCLOSURE ──────┐
                │  disclosure_tpl   │   (P5)
                └──────┬────────────┘
                       ▼
                ┌─ HALLUC CHECK ───┐
                │ hallucination_chk │  (P6)
                └──────┬────────────┘
                       │
                       ├── DIRTY ──► STOP: fix the draft, re-run
                       │
                       ▼ (CLEAN / MINOR DRIFT)
                  READY TO SEND

Most of the steps require human judgement; the orchestrator's job is to keep
the bookkeeping in one place (state file, log file, artefact directory),
enforce the verdict gates, and ensure the researcher doesn't skip the
hallucination check before send.

USAGE

  # Initialise a new investigation:
  python3 mkii_run.py init --bug-id EIGRPD-002 --daemon eigrpd \\
      --source-root user@host:/path/to/openbsd-src

  # Drive forward (each step writes to the state file):
  python3 mkii_run.py screen          # runs ranker, writes top-20
  python3 mkii_run.py audit <fnname>  # marks researcher's candidate
  python3 mkii_run.py harness         # generates *_verify.c
  # ... researcher fills TODOs, builds, runs ASAN, records result manually
  python3 mkii_run.py asan <verdict>  # records ASAN verdict
  python3 mkii_run.py frame --addr 0x25e80 --buf-offset -128 --buf-size 16 --oob-size 16
  python3 mkii_run.py live <verdict>  # records live test result
  python3 mkii_run.py draft           # generates disclosure email
  python3 mkii_run.py check           # runs hallucination_check.py
  python3 mkii_run.py status          # show current pipeline state

The state file (`.mkii.json` in CWD by default) is a single JSON document
that captures every decision and gate verdict, so a run can be paused and
resumed across sessions.

DESIGN NOTES

  This is a thin glue layer. The orchestrator does not auto-decide gate
  outcomes — researcher records each verdict explicitly. The point is
  the state file: a durable, inspectable record of every decision in
  the chain, so you can rewind and re-decide without losing context.
"""

import argparse
import datetime
import json
import os
import subprocess
import sys


STATE_DEFAULT = ".mkii.json"

# Tool dispatch goes through `python -m <module>` so penfold works once installed.
TOOLS = {
    "frame_check":         "penfold.verify.frame_check",
    "fingerprint_locate":  "penfold.verify.fingerprint_locate",
    "harness_gen":         "penfold.harness.harness_gen",
    "disclosure_tpl":      "penfold.disclose.disclosure_template",
    "hallucination_check": "penfold.disclose.hallucination_check",
}


def _tool_cmd(key: str) -> list:
    """Build a [python, -m, module] prefix for invoking a penfold subcommand."""
    return [sys.executable, "-m", TOOLS[key]]


def load_state(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)


def save_state(path: str, state: dict) -> None:
    state["last_update"] = datetime.datetime.now().isoformat(timespec="seconds")
    with open(path, "w") as f:
        json.dump(state, f, indent=2)


def cmd_init(args, state: dict) -> dict:
    if state.get("bug_id"):
        sys.exit(f"ERROR: state file already initialised for {state['bug_id']}")
    state.update({
        "bug_id": args.bug_id,
        "daemon": args.daemon,
        "source_root": args.source_root,
        "binary_root": args.binary_root,
        "vendor": args.vendor,
        "stage": "INIT",
        "history": [{"event": "init", "at": datetime.datetime.now().isoformat()}],
    })
    print(f"Initialised investigation for {args.bug_id} ({args.daemon}).")
    print(f"State: {args.state}")
    return state


def cmd_status(args, state: dict) -> dict:
    if not state:
        print("No state. Run `init` first.")
        return state
    print(f"Bug ID:       {state.get('bug_id')}")
    print(f"Daemon:       {state.get('daemon')}")
    print(f"Stage:        {state.get('stage')}")
    print(f"Source root:  {state.get('source_root')}")
    print(f"Binary root:  {state.get('binary_root')}")
    print(f"Last update:  {state.get('last_update')}")
    print()
    print("Gate verdicts:")
    for gate in ("screen", "audit", "harness", "asan", "frame", "live", "draft", "check"):
        v = state.get("gates", {}).get(gate)
        if v is None:
            print(f"  {gate:<10}  (pending)")
        else:
            print(f"  {gate:<10}  {v}")
    return state


def cmd_screen(args, state: dict) -> dict:
    """Placeholder: invoke ranker. In practice we just record the candidate
    list, since the ranker is the rmt_score.py script that lives elsewhere."""
    require_stage(state, "INIT")
    print("Run your ranker (tmp/rmt_score.py or equivalent) against the source")
    print(f"  src: {state.get('source_root')}")
    print("Capture the top-20 list and paste candidate function names below,")
    print("one per line. End with a blank line:")
    candidates = []
    while True:
        try:
            line = input(">> ").strip()
        except EOFError:
            break
        if not line:
            break
        candidates.append(line)
    state.setdefault("gates", {})["screen"] = f"{len(candidates)} candidates"
    state["candidates"] = candidates
    state["stage"] = "AUDITED" if candidates else "INIT"
    state["history"].append({"event": "screen", "n": len(candidates),
                              "at": datetime.datetime.now().isoformat()})
    print(f"Recorded {len(candidates)} candidates.")
    return state


def cmd_audit(args, state: dict) -> dict:
    """Mark the researcher's chosen candidate from the screen output."""
    require_stage(state, "AUDITED")
    if args.target_fn not in state.get("candidates", []):
        print(f"WARNING: {args.target_fn} not in recorded candidates; recording anyway.")
    state.setdefault("gates", {})["audit"] = args.target_fn
    state["target_fn"] = args.target_fn
    state["stage"] = "HARNESSED"  # next step is harness
    state["history"].append({"event": "audit", "target": args.target_fn,
                              "at": datetime.datetime.now().isoformat()})
    print(f"Audit target: {args.target_fn}")
    return state


def cmd_harness(args, state: dict) -> dict:
    """Invoke harness_gen.py to scaffold a *_verify.c."""
    require_stage(state, "HARNESSED")
    out = f"{state['bug_id'].lower().replace('-', '_')}_{state['target_fn']}_verify.c"
    cmd = [
        *_tool_cmd("harness_gen"),
        "--bug-id", state["bug_id"],
        "--target-fn", state["target_fn"],
        "--daemon", state["daemon"],
        "--output", out,
        "--force",
    ]
    print(f"$ {' '.join(cmd)}")
    rc = subprocess.call(cmd)
    state.setdefault("gates", {})["harness"] = out if rc == 0 else f"FAIL rc={rc}"
    state["harness_file"] = out
    state["stage"] = "ASAN_WAIT"
    state["history"].append({"event": "harness", "out": out,
                              "at": datetime.datetime.now().isoformat()})
    if rc == 0:
        print(f"\nFill in TODOs in {out}, build, run ASAN, then run:")
        print(f"  mkii_run.py asan positive   (or)   mkii_run.py asan clean")
    return state


def cmd_asan(args, state: dict) -> dict:
    require_stage(state, "ASAN_WAIT")
    if args.verdict not in ("positive", "clean"):
        sys.exit("ERROR: asan verdict must be 'positive' or 'clean'")
    state.setdefault("gates", {})["asan"] = args.verdict
    state["stage"] = "FRAME_WAIT" if args.verdict == "positive" else "DONE_NO_DEFECT"
    state["history"].append({"event": "asan", "verdict": args.verdict,
                              "at": datetime.datetime.now().isoformat()})
    if args.verdict == "clean":
        print("ASAN clean — no defect. Investigation closed.")
    else:
        print("ASAN positive. Next: run frame_check.py.")
    return state


def cmd_frame(args, state: dict) -> dict:
    require_stage(state, "FRAME_WAIT")
    if not state.get("binary_root"):
        sys.exit("ERROR: no binary_root in state — pass --binary-root at init")
    binary = os.path.join(state["binary_root"], state["daemon"])
    cmd = [
        *_tool_cmd("frame_check"),
        binary,
        "--arch", args.arch,
        "--addr", args.addr,
        "--buf-offset", args.buf_offset,
        "--buf-size", str(args.buf_size),
        "--oob-size", str(args.oob_size),
        "--json",
    ]
    print(f"$ {' '.join(cmd)}")
    try:
        out = subprocess.check_output(cmd, text=True)
    except subprocess.CalledProcessError as e:
        sys.exit(f"frame_check failed: {e}")
    d = json.loads(out)
    verdict = d["verdict"]["classification"]
    state.setdefault("gates", {})["frame"] = verdict
    state["frame_layout"] = d["layout"]
    state["frame_verdict"] = d["verdict"]
    state["history"].append({"event": "frame", "verdict": verdict,
                              "at": datetime.datetime.now().isoformat()})
    if verdict.startswith("FRAME-DEFANGED"):
        state["stage"] = "HARDENING_NOTE"
        print(f"\nVerdict: {verdict}")
        print("→ Treat as a hardening-class note, not a live-exploitable finding.")
        print("  Live test optional; not required for disclosure.")
    elif verdict == "REQUIRES-LIVE-TEST":
        state["stage"] = "LIVE_WAIT"
        print(f"\nVerdict: {verdict}")
        print("→ Frame analysis ambiguous. Live test required.")
    else:  # FRAME-VULNERABLE-*
        state["stage"] = "LIVE_WAIT"
        print(f"\nVerdict: {verdict}")
        print("→ Live test required to promote to FINDING.")
    return state


def cmd_live(args, state: dict) -> dict:
    require_stage(state, ("LIVE_WAIT", "HARDENING_NOTE"))
    if args.verdict not in ("crash", "no-crash", "skipped"):
        sys.exit("ERROR: live verdict must be 'crash', 'no-crash', or 'skipped'")
    state.setdefault("gates", {})["live"] = args.verdict
    state["history"].append({"event": "live", "verdict": args.verdict,
                              "at": datetime.datetime.now().isoformat()})
    if args.verdict == "crash":
        state["stage"] = "DRAFT_WAIT"
        print("Live crash confirmed. Promote to FINDING. Run `draft` next.")
    else:
        state["stage"] = "DRAFT_WAIT"  # still draftable as hardening note
        print(f"Live verdict {args.verdict}. Drafting as hardening note.")
    return state


def cmd_draft(args, state: dict) -> dict:
    require_stage(state, "DRAFT_WAIT")
    out = f"{state['bug_id']}_disclosure_email.txt"
    severity = state.get("severity", "medium")
    cmd = [
        *_tool_cmd("disclosure_tpl"),
        "--bug-id", state["bug_id"],
        "--vendor", state.get("vendor", "openbsd"),
        "--target", state["daemon"],
        "--short-title", args.short_title or f"OOB in {state['daemon']} {state['target_fn']}",
        "--severity", severity,
        "--auth", args.auth or "pre-auth",
        "--output", out,
        "--force",
    ]
    print(f"$ {' '.join(cmd)}")
    rc = subprocess.call(cmd)
    state.setdefault("gates", {})["draft"] = out if rc == 0 else f"FAIL rc={rc}"
    state["draft_file"] = out
    state["stage"] = "CHECK_WAIT"
    state["history"].append({"event": "draft", "out": out,
                              "at": datetime.datetime.now().isoformat()})
    if rc == 0:
        print(f"\nFill TODOs in {out}, then run `mkii_run.py check`.")
    return state


def cmd_check(args, state: dict) -> dict:
    require_stage(state, "CHECK_WAIT")
    cmd = [
        *_tool_cmd("hallucination_check"),
        state["draft_file"],
        "--source-root", state["source_root"],
    ]
    if state.get("binary_root"):
        cmd += ["--binary-root", state["binary_root"]]
    cmd += ["--report", f"{state['bug_id']}_halluc_report.md"]
    print(f"$ {' '.join(cmd)}")
    rc = subprocess.call(cmd)
    verdict = {0: "CLEAN", 1: "MINOR-DRIFT", 2: "DIRTY"}.get(rc, f"UNKNOWN-rc-{rc}")
    state.setdefault("gates", {})["check"] = verdict
    state["history"].append({"event": "check", "verdict": verdict,
                              "at": datetime.datetime.now().isoformat()})
    if verdict == "CLEAN":
        state["stage"] = "READY_TO_SEND"
        print("\n✓ CLEAN — draft is ready. Review one more time, then send.")
    elif verdict == "MINOR-DRIFT":
        state["stage"] = "READY_TO_SEND_WITH_FIXES"
        print("\n△ MINOR DRIFT — fix the flagged items, then re-run check.")
    else:
        state["stage"] = "CHECK_WAIT"
        print("\n✗ DIRTY — fix the draft and re-run check before sending.")
    return state


# ---- Plumbing ----

def require_stage(state: dict, allowed) -> None:
    if isinstance(allowed, str):
        allowed = (allowed,)
    cur = state.get("stage", "NEW")
    if cur not in allowed:
        sys.exit(
            f"ERROR: current stage is {cur}; this command requires one of {allowed}.\n"
            f"Run `mkii_run.py status` to see what to do next."
        )


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--state", default=STATE_DEFAULT, help="State file path")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init")
    pi.add_argument("--bug-id", required=True)
    pi.add_argument("--daemon", required=True)
    pi.add_argument("--source-root", required=True)
    pi.add_argument("--binary-root", default=None)
    pi.add_argument("--vendor", default="openbsd")

    sub.add_parser("status")
    sub.add_parser("screen")

    pa = sub.add_parser("audit")
    pa.add_argument("target_fn")

    sub.add_parser("harness")

    pas = sub.add_parser("asan")
    pas.add_argument("verdict", choices=["positive", "clean"])

    pf = sub.add_parser("frame")
    pf.add_argument("--arch", required=True, choices=["x86_64", "aarch64"])
    pf.add_argument("--addr", required=True)
    pf.add_argument("--buf-offset", required=True)
    pf.add_argument("--buf-size", type=int, required=True)
    pf.add_argument("--oob-size", type=int, required=True)

    pl = sub.add_parser("live")
    pl.add_argument("verdict", choices=["crash", "no-crash", "skipped"])

    pd = sub.add_parser("draft")
    pd.add_argument("--short-title", default=None)
    pd.add_argument("--auth", default=None)

    sub.add_parser("check")

    args = p.parse_args()

    state = load_state(args.state)
    handlers = {
        "init":    cmd_init,
        "status":  cmd_status,
        "screen":  cmd_screen,
        "audit":   cmd_audit,
        "harness": cmd_harness,
        "asan":    cmd_asan,
        "frame":   cmd_frame,
        "live":    cmd_live,
        "draft":   cmd_draft,
        "check":   cmd_check,
    }
    state = handlers[args.cmd](args, state)
    if state:
        save_state(args.state, state)


if __name__ == "__main__":
    main()
