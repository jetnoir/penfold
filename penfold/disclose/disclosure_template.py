#!/usr/bin/env python3
"""
disclosure_template.py — Mk II pipeline priority 5 tool.

Originally tools/05_disclose/disclosure_template.py from the Security_Research
campaign, extracted 2026-05-26 for penfold v0.1.0. Gate-enforced scaffolding.

Generate a coordinated-disclosure email skeleton from a YAML or CLI-arg
profile. Pulled from the structure that emerged across the 4 OpenBSD
emails (OSPFD-001, OSPF6D-001, SNMPD-001, EIGRPD-001) and the 3 Apple
write-ups (MAILDROP-01, PING-01, SMB-01A).

The template covers the 90% boilerplate — recipient line, subject line,
introduction, affected-versions block, component pointers, severity block
with CVSS, vulnerable-code block, reachability block, attack flow, live
evidence, recommended fix, references, sign-off.

The researcher fills in: the bug-specific content (vulnerable code, attack
flow, CVSS reasoning, fix shape).

USAGE

  python3 disclosure_template.py \\
      --bug-id EIGRPD-002 \\
      --vendor openbsd \\
      --target eigrpd \\
      --short-title "pre-auth single-packet DoS in eigrpd via [...]" \\
      --severity medium \\
      --output /tmp/EIGRPD-002_disclosure_email.txt

VENDOR PROFILES

  --vendor openbsd     → security@openbsd.org or bugs@openbsd.org, OpenBSD
                         norm tone (terse, technical, no academic framing)
  --vendor apple       → product-security@apple.com, Apple norm tone
                         (formal, CVE-aware, mention bounty programme)
  --vendor msrc        → MSRC portal flow (note: portal not email, but
                         the text body is similar shape; use this for
                         the prose part of a portal submission)
  --vendor generic     → no vendor-specific tweaks; fill recipient by hand

The vendor profile only affects: subject-line conventions, recipient line,
opening salutation, and one or two phrases the vendor prefers (e.g. OpenBSD
norm: do not capitalise SEVERITY headers like marketing copy; Apple norm:
acknowledge their bounty programme explicitly).
"""

import argparse
import datetime
import os
import re
import sys
import textwrap


# --- Caller-bounds gate ----------------------------------------------------
# Lesson logged 2026-05-25 from HUNT_UNBOUND_PRIORART_CHECK.md: rmt_null_test
# surfaces size_t-arithmetic shapes whose exploitability requires caller-side
# reasoning the ranker doesn't perform. 3/3 unbound candidates were FPs because
# the callers all clamped the length at the wire/config boundary. Any disclosure
# that targets a function containing size_t arithmetic, memcpy/memmove/bcopy
# with a computed length, or a widening integer cast MUST fill in the CALLER-
# BOUNDS ANALYSIS block before send. The gate is enforced by:
#   1. Always emitting the block in the draft.
#   2. Refusing to render unless the researcher has either provided the
#      verdict on the CLI (--caller-bounds-verdict TRULY-UNBOUNDED|...)
#      OR passed --legacy-skip-gate for grandfathering already-sent drafts.
# If a vulnerable-code snippet is passed via --vulnerable-code-file, we
# auto-trigger the gate when the snippet matches any of these patterns.

GATE_TRIGGER_PATTERNS = [
    (re.compile(r"\bsize_t\b[^;{}]*[+\-*]"), "size_t arithmetic"),
    (re.compile(r"\b(memcpy|memmove|bcopy)\s*\([^;]*[+\-*][^;]*\)"),
     "mem*() with computed length"),
    (re.compile(r"\(\s*size_t\s*\)\s*[A-Za-z_]"), "cast to size_t (widening risk)"),
    (re.compile(r"\(\s*u?int(?:8|16|32|64)_t\s*\)\s*[A-Za-z_]"),
     "narrowing/widening integer cast"),
]

GATE_VERDICTS = (
    "TRULY-UNBOUNDED",
    "BOUNDED-BY-CALLER",
    "BOUNDED-BY-POSTCHECK",
    "DESIGN-INVARIANT",
)

AUTO_REJECT_VERDICTS = ("BOUNDED-BY-CALLER", "BOUNDED-BY-POSTCHECK", "DESIGN-INVARIANT")


def gate_required(vulnerable_code_text):
    """Return list of (pattern_label, match_text) if gate triggers, else []."""
    if not vulnerable_code_text:
        return []
    triggers = []
    for rx, label in GATE_TRIGGER_PATTERNS:
        m = rx.search(vulnerable_code_text)
        if m:
            triggers.append((label, m.group(0)))
    return triggers


VENDOR_PROFILES = {
    "openbsd": {
        "to": "security@openbsd.org",
        "salutation": "Hello,",
        "intro_template": (
            "I am reporting {short_title} in OpenBSD {target}. "
            "{auth_phrase} The bug has been present in the source tree "
            "since {introduced_when}."
        ),
        "patch_recipient": "OpenBSD's security team",
        "tone_notes": "Terse, technical, no academic framing or Paper N references.",
    },
    "apple": {
        "to": "product-security@apple.com",
        "salutation": "Apple Product Security team,",
        "intro_template": (
            "I am reporting {short_title} in {target}. "
            "{auth_phrase} I am submitting this through your coordinated "
            "disclosure process for review and possible inclusion in a "
            "future security update."
        ),
        "patch_recipient": "Apple Product Security",
        "tone_notes": "Formal, CVE-aware, mention bounty programme if relevant.",
    },
    "msrc": {
        "to": "(via MSRC portal — https://msrc.microsoft.com/report/)",
        "salutation": "Microsoft Security Response Center team,",
        "intro_template": (
            "I am reporting {short_title} in {target}. "
            "{auth_phrase} Submitting via the MSRC portal for triage."
        ),
        "patch_recipient": "MSRC",
        "tone_notes": "Formal, CVE-aware, MSRC has a 90-day default coordination window.",
    },
    "generic": {
        "to": "TODO: fill recipient address",
        "salutation": "Hello,",
        "intro_template": (
            "I am reporting {short_title} in {target}. {auth_phrase}"
        ),
        "patch_recipient": "your security team",
        "tone_notes": "",
    },
}

SEVERITY_CVSS = {
    "low":      "AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?  ≤ 3.9",
    "medium":   "AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?  4.0–6.9",
    "high":     "AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?  7.0–8.9",
    "critical": "AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?  9.0–10.0",
}

SKELETON = """\
To: {to}
Subject: {subject}

{salutation}

{intro}

This is finding {bug_id}. {prior_disclosures_note}

---

AFFECTED VERSIONS

  Vulnerable:   {affected_versions}
  Confirmed:    {confirmed_versions}
  Introduced:   {introduced_when}

---

COMPONENT

  {component_paths}

---

SUMMARY

  TODO: 2–4 sentences. What is the defect? Where in the code? What does an
  attacker have to do to reach it? What is the impact when reached?

---

SEVERITY

  {severity_label} ({severity_description}).

  CVSS v3.1: {cvss_hint}

  TODO: 2–3 sentences expanding on the severity. Be honest about what is and
  is NOT promotable. Example phrasings:
    - "Length axis is fully attacker-controlled; byte axis is fixed at X."
    - "No exfiltration channel; the read value is consumed by a length check."
    - "Exploitation beyond DoS not evidenced."

---

VULNERABLE CODE

  TODO: paste the offending source snippet verbatim, ~5–15 lines max.
  Annotate the suspect line with a /* SUSPECT */ comment.

  Reference: {component_source_pointer}

---

CALLER-BOUNDS ANALYSIS (mandatory for any size_t arithmetic sink)

  Gate trigger:        {gate_trigger_summary}
  Call sites enumerated:
{caller_bounds_call_sites}

  Per-call-site upper bound on attacker-controlled length:
{caller_bounds_per_site}

  Post-check between arithmetic and sink:    {caller_bounds_postcheck}

  Verdict:             {caller_bounds_verdict}

  Detector evidence:   {caller_bounds_detector_evidence}

  Rationale (one paragraph — must address every call site):
    {caller_bounds_rationale}

---

REACHABILITY

  TODO: describe the wire-format / RPC / state-machine path a remote
  attacker traverses to reach the bug. Include:
    - Pre-conditions (auth, session state, link-local, etc.)
    - Any gates the attacker must satisfy (checksums, version fields,
      magic bytes, type fields)
    - Minimum trigger size / shape

---

ATTACK FLOW

  TODO: numbered steps the attacker takes. Be concrete about the bytes —
  hex dump of the smallest packet that triggers the bug is ideal.

---

LIVE EVIDENCE

  TODO: If you reproduced the bug on a stock binary, paste the dmesg /
  syslog / coredump excerpt. If you only reproduced via harness, say so
  plainly and describe what is and isn't proven.

  Standing rule: if there is no PoC that objectively proves the
  vulnerability, frame it as a CANDIDATE / hardening note rather than a
  confirmed finding.

---

RECOMMENDED FIX

  TODO: the one-line clamp or short patch you propose. Recommend ingress-
  boundary validation as the primary fix; defence-in-depth clamps at the
  receiving function as the secondary fix. Avoid over-prescribing per-site
  patches — let {patch_recipient} decide.

---

PROOF OF CONCEPT

  TODO: name + build instructions for the PoC artefact. Attach by encrypted
  ZIP if the vendor requires it (Apple/MSRC) or include inline if small and
  the vendor norm is plain-text (OpenBSD).

  Build:  TODO
  Run:    TODO

---

REFERENCES

  TODO: source file + version tags, CWE, CVSS, prior CVEs in the same family
  if any, any related public discussion.

---

Thank you for your time.

{signature_block}
"""


def main():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--bug-id", required=True, help="e.g. EIGRPD-002")
    p.add_argument("--vendor", default="generic",
                   choices=list(VENDOR_PROFILES.keys()))
    p.add_argument("--target", required=True,
                   help="Affected product name (e.g. 'eigrpd', 'iCloud Maildrop')")
    p.add_argument("--short-title", required=True,
                   help="One-line summary for subject/intro, ~10-15 words")
    p.add_argument("--severity", default="medium",
                   choices=list(SEVERITY_CVSS.keys()))
    p.add_argument("--auth", default="post-auth",
                   choices=["pre-auth", "post-auth", "post-session", "post-adjacency",
                            "local", "physical"])
    p.add_argument("--affected-versions",
                   default="TODO: fill affected version range")
    p.add_argument("--confirmed-versions",
                   default="TODO: fill confirmed-affected version + build")
    p.add_argument("--introduced-when",
                   default="TODO: file version + date introduced")
    p.add_argument("--component-paths",
                   default="TODO: usr.sbin/<daemon>/<file>.c — <function>(), lines X–Y")
    p.add_argument("--component-source-pointer", default="TODO: marc.info / GitHub URL")
    p.add_argument("--prior-disclosures-note", default="",
                   help="e.g. 'OSPFD-001, OSPF6D-001 reported separately.'")
    p.add_argument("--signature-name", default="Stuart Thomas",
                   help="Signature block name")
    p.add_argument("--signature-affiliation", default="independent research, pro bono")
    p.add_argument("--output", required=True)
    p.add_argument("--force", action="store_true")
    # --- caller-bounds gate options (added 2026-05-25) ---
    p.add_argument("--vulnerable-code-file",
                   help="Path to file containing the vulnerable-code snippet. "
                        "Used to auto-detect whether the caller-bounds gate is required.")
    p.add_argument("--caller-bounds-verdict",
                   choices=list(GATE_VERDICTS),
                   help="Required (unless --legacy-skip-gate) when the gate triggers.")
    p.add_argument("--caller-bounds-detector-json",
                   help="Path to a caller_bounds_detector.py JSON output to embed.")
    p.add_argument("--caller-bounds-rationale",
                   default="",
                   help="One-paragraph human-written rationale for the verdict.")
    p.add_argument("--caller-bounds-postcheck",
                   default="TODO: yes/no/N/A",
                   help="Is there a post-check between the arithmetic and the sink?")
    p.add_argument("--legacy-skip-gate", action="store_true",
                   help="Grandfather flag for drafts that pre-date the gate "
                        "(e.g. already-sent OpenBSD bugs, OpenSMTPD m_get_sockaddr). "
                        "Skips gate enforcement; emits a notice in the draft.")
    args = p.parse_args()

    if os.path.exists(args.output) and not args.force:
        sys.exit(f"ERROR: {args.output} exists; use --force to overwrite")

    profile = VENDOR_PROFILES[args.vendor]

    auth_phrase = {
        "pre-auth": "No authentication, session state, or prior interaction is required.",
        "post-auth": "An authenticated peer relationship is required.",
        "post-session": "A completed protocol session is required.",
        "post-adjacency": "A completed protocol adjacency (e.g. routing peer) is required.",
        "local": "Local access on the affected host is required.",
        "physical": "Physical access to the affected host is required.",
    }[args.auth]

    intro = profile["intro_template"].format(
        short_title=args.short_title,
        target=args.target,
        auth_phrase=auth_phrase,
        introduced_when=args.introduced_when,
    )

    severity_label = args.severity.upper()
    severity_description = {
        "low": "limited impact",
        "medium": "moderate impact",
        "high": "significant impact",
        "critical": "severe impact",
    }[args.severity]

    subject = f"{args.short_title} — {args.target}"
    if args.vendor == "openbsd":
        # OpenBSD norm: no "[VULN]" prefix, terse
        subject = args.short_title
    elif args.vendor == "apple":
        # Apple norm: state product family in subject
        subject = f"[{args.bug_id}] {args.short_title}"
    elif args.vendor == "msrc":
        subject = f"[{args.bug_id}] {args.short_title}"

    signature_block = f"{args.signature_name}\n{args.signature_affiliation}"

    # --- Caller-bounds gate enforcement ----------------------------------
    vuln_code_text = ""
    if args.vulnerable_code_file:
        try:
            with open(args.vulnerable_code_file, "r", encoding="utf-8",
                      errors="replace") as fp:
                vuln_code_text = fp.read()
        except OSError as e:
            sys.exit(f"ERROR: --vulnerable-code-file unreadable: {e}")

    triggers = gate_required(vuln_code_text)
    gate_trigger_summary = (
        "; ".join(f"{lbl} ({txt!r})" for lbl, txt in triggers)
        if triggers else
        ("NOT TRIGGERED (no size_t arithmetic / mem*-with-computed-length / "
         "widening cast detected in snippet)" if vuln_code_text else
         "UNKNOWN (no --vulnerable-code-file provided; gate-fill is the "
         "researcher's responsibility)")
    )

    # Embed detector JSON if provided
    detector_data = None
    if args.caller_bounds_detector_json:
        try:
            import json as _json
            with open(args.caller_bounds_detector_json, "r") as fp:
                detector_data = _json.load(fp)
        except (OSError, ValueError) as e:
            sys.exit(f"ERROR: detector JSON unreadable: {e}")

    if detector_data:
        call_site_lines = []
        per_site_lines = []
        for cs in detector_data.get("call_sites", []):
            call_site_lines.append(f"    - {cs['file']}:{cs['line']}  "
                                   f"{cs['text'].strip()[:100]}")
            for a in cs.get("args", []):
                if a.get("length_like"):
                    bounds = a.get("visible_bounds", [])
                    if bounds:
                        for b in bounds:
                            per_site_lines.append(
                                f"    - {cs['file']}:{cs['line']}  arg={a['expr']!r}  "
                                f"{b['kind']} {b.get('var','')} {b.get('op','')} "
                                f"{b.get('const','')}  "
                                f"(const_value={b.get('const_value')})"
                            )
                    else:
                        per_site_lines.append(
                            f"    - {cs['file']}:{cs['line']}  arg={a['expr']!r}  "
                            f"NO VISIBLE BOUND in immediate caller context"
                        )
        caller_bounds_call_sites = "\n".join(call_site_lines) or \
            "    (none — detector returned 0 call sites; investigate)"
        caller_bounds_per_site = "\n".join(per_site_lines) or \
            "    (no length-like arguments identified by detector heuristic)"
        caller_bounds_detector_evidence = (
            f"caller_bounds_detector.py JSON embedded; "
            f"{detector_data.get('call_site_count', 0)} call sites; "
            f"auto-suggest = {detector_data.get('auto_verdict_suggestion', 'unknown')}"
        )
    else:
        caller_bounds_call_sites = (
            "    TODO: list every call site of the target function "
            "(use caller_bounds_detector.py --func <name> --source <root>)"
        )
        caller_bounds_per_site = (
            "    TODO: for each call site, state the upper bound on any "
            "attacker-controlled length argument."
        )
        caller_bounds_detector_evidence = (
            "TODO: run caller_bounds_detector.py and pass --caller-bounds-detector-json"
        )

    # Enforce
    if triggers and not args.legacy_skip_gate:
        if not args.caller_bounds_verdict:
            sys.exit(
                f"ERROR: caller-bounds gate is REQUIRED — vulnerable code matches:\n"
                f"  {gate_trigger_summary}\n"
                f"Pass --caller-bounds-verdict {{{','.join(GATE_VERDICTS)}}}\n"
                f"or --legacy-skip-gate if grandfathering a pre-2026-05-25 draft."
            )
        if args.caller_bounds_verdict in AUTO_REJECT_VERDICTS:
            sys.exit(
                f"\nGATE AUTO-REJECTED: verdict = {args.caller_bounds_verdict}\n"
                f"The caller-side bound makes this an FP / hardening note rather than\n"
                f"a sendable disclosure. If you believe this is wrong, document why in\n"
                f"--caller-bounds-rationale and override with --legacy-skip-gate.\n"
                f"Triggers: {gate_trigger_summary}\n"
            )
        # Detector cross-check: if detector suggests BOUNDED-BY-CALLER and the
        # human says TRULY-UNBOUNDED, warn loudly but allow.
        if detector_data:
            auto = detector_data.get("auto_verdict_suggestion", "")
            if auto.startswith("BOUNDED-BY-CALLER") and \
               args.caller_bounds_verdict == "TRULY-UNBOUNDED":
                print(
                    "WARNING: detector auto-suggested BOUNDED-BY-CALLER but human "
                    "verdict is TRULY-UNBOUNDED. Make sure --caller-bounds-rationale "
                    "explains why the detector heuristic is wrong here.",
                    file=sys.stderr,
                )

    caller_bounds_verdict = args.caller_bounds_verdict or (
        "TODO (gate not yet filled — re-run with --caller-bounds-verdict)"
    )
    if args.legacy_skip_gate:
        caller_bounds_verdict += "  [LEGACY-SKIP-GATE applied]"

    caller_bounds_rationale = args.caller_bounds_rationale or (
        "TODO: one paragraph covering every call site, citing the trust "
        "boundary that bounds the length, and explaining why the bound holds."
    )

    rendered = SKELETON.format(
        to=profile["to"],
        subject=subject,
        salutation=profile["salutation"],
        intro=intro,
        bug_id=args.bug_id,
        prior_disclosures_note=args.prior_disclosures_note or "(no prior related disclosures)",
        affected_versions=args.affected_versions,
        confirmed_versions=args.confirmed_versions,
        introduced_when=args.introduced_when,
        component_paths=args.component_paths,
        component_source_pointer=args.component_source_pointer,
        severity_label=severity_label,
        severity_description=severity_description,
        cvss_hint=SEVERITY_CVSS[args.severity],
        patch_recipient=profile["patch_recipient"],
        signature_block=signature_block,
        gate_trigger_summary=gate_trigger_summary,
        caller_bounds_call_sites=caller_bounds_call_sites,
        caller_bounds_per_site=caller_bounds_per_site,
        caller_bounds_postcheck=args.caller_bounds_postcheck,
        caller_bounds_verdict=caller_bounds_verdict,
        caller_bounds_detector_evidence=caller_bounds_detector_evidence,
        caller_bounds_rationale=caller_bounds_rationale,
    )

    with open(args.output, "w") as fp:
        fp.write(rendered)

    line_count = len(rendered.splitlines())
    print(f"Wrote {args.output} ({line_count} lines).")
    print(f"Vendor profile: {args.vendor}")
    print(f"Tone notes: {profile['tone_notes']}")
    print()
    print("TODOs to fill before sending:")
    print("  1. SUMMARY block (2–4 sentences)")
    print("  2. VULNERABLE CODE block (paste snippet, mark suspect line)")
    print("  3. REACHABILITY block (pre-conditions + gates + min trigger)")
    print("  4. ATTACK FLOW block (numbered steps + hex if useful)")
    print("  5. LIVE EVIDENCE block (or CANDIDATE framing if no live PoC)")
    print("  6. RECOMMENDED FIX block (one-line clamp)")
    print("  7. PROOF OF CONCEPT block (build + run instructions)")
    print("  8. REFERENCES block (source URL + CWE + CVSS)")
    print()
    print("Then: hallucination_check.py on the draft before sending.")


if __name__ == "__main__":
    main()
