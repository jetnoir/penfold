# Methodology

The discipline penfold encodes, distilled from the May 2026 OpenBSD
research campaign. Read this before you change a tool, and before you
disclose a finding produced with one.

## 1. The single most important claim

**Source-level UB on OpenBSD daemons does not predict live exploitability
on the shipped binaries.**

13 source-confirmed defects across 13 lineages produced 4 live-confirmed
findings (all DoS or info-disclosure, zero RCE). Every memory-corruption
primitive observed in the campaign was absorbed at the
corruption-to-control-flow boundary by one of the seven mechanisms
catalogued below. The ranker that surfaced the defects worked correctly:
the live-negative outcomes are a property of the *shipped binary*, not of
the methodology.

The practical consequence: penfold tools surface candidates. Surfacing is
necessary and not sufficient. The deciding step is always disassembling the
running binary and walking its actual stack frame — `frame_check.py` is the
tool that automates that.

## 2. The seven absorption mechanisms

A defect surfaces in source. It then has to climb through whatever the
compiler, the libc, the kernel, the application's own input bounds, and
the platform's hardening posture have put in its way. These seven
mechanisms were each observed multiple times in the campaign and each
turned an apparent OOB into a non-exploitable outcome.

1. **Compiler stack-layout slack.** Modern clang on OpenBSD spills
   callee-saves and leaves alignment slack between local arrays and the
   saved frame pointer / return slot. Small OOB writes land in slack and
   never reach a control-flow-relevant slot. Observed on OSPF6D-003 amd64
   (Site 1 and Site 4), LDPD-001, and the EIGRPD-001 primitive
   characterisation. The deciding step is the actual frame layout, not the
   source-level buffer-size arithmetic.

2. **Stack canary at `[rbp-8]`.** OpenBSD's stock canary scheme is `mov
   _canary(%rip),%r11 ; xor (%rsp),%r11 ; push %r11` at function prologue,
   verified at epilogue. An OOB that overlaps the canary slot will trigger
   `__stack_smash_handler` and SIGABRT before the saved RIP is consumed.
   This is qualitatively different from Linux glibc's `%fs:0x28` scheme —
   `frame_check.py` knows about both and is OpenBSD-tuned by default.

3. **Application-level input bound.** The application's own
   `recvfromto()`, `read()`, or imsg-buffer-size constant caps the
   attacker-controllable iteration count before the parser ever runs.
   Observed defending IKED-001 across OpenBSD and FreeBSD ports (the 8 KB
   `IKED_MSGBUF_MAX` truncates the recursive transform chain). This
   mechanism transfers with the source because the defense lives in the
   upstream tree.

4. **PAC-signed LR on arm64.** OpenBSD/arm64 builds with PAC, which signs
   the link register on function entry and verifies on return. An OOB that
   overwrites the saved LR turns into `brk #1` SIGILL on `autiasp`,
   deterministically. Observed defanging OSPF6D-003 on arm64 at all four
   sites. `frame_check.py` recognises the prologue pattern and emits
   `FRAME-DEFANGED-BY-PAC`.

5. **ProPolice array-size reordering.** OpenBSD's clang places larger
   arrays closer to the canary. A smaller array OOB-read past first
   traverses the larger array's content, often exhausting attacker control
   before reaching the canary slot. Observed on DHCPLEASED-001
   (`nameservers[32B]` OOB-read 220 bytes into `routes[4KB+]`, never
   reaching `[rbp-8]`). Structurally similar to mechanism 1 but
   specifically attributable to ProPolice's documented array-size sort. A
   future variant on a frame with ONLY the OOB'd array would NOT be
   absorbed.

6. **Encoding-level length cap.** The wire encoding itself enforces a
   maximum length the parser cannot exceed. Observed on FreeBSD `bsnmpd`:
   BER-encoded length fields are bounded by their length-of-length byte,
   so the parser cannot be asked to copy more bytes than the encoding
   admits. This generalises to other TLV-shaped protocols where the type
   tag implies a finite-length encoding.

7. **State-machine clear of gating flag.** The defect lives behind a
   state-machine flag that the daemon clears before the vulnerable code
   path runs. Observed on NTPD `handle_auto_reachability`: the
   reachability-bit clear runs in the same path that would otherwise
   reach the defect, so the gate is never open simultaneously with the
   defect. This is the subtlest of the seven — it requires reading the
   state-machine, not just the function.

## 3. The pre-registration discipline

Before running a new signal against a corpus, the signal's direction (lower
is bug-shaped, or higher is bug-shaped) is pre-registered in writing. This
prevents the "look at the data, pick the direction, claim a result"
failure mode that produced the Wave-10 walk-backs.

The Wave 10 N=11,415 corpus expansion delivered an empirical verdict that
contradicted several prior claims made on a N=5 hand-curated positive set.
Specifically:

- `rmt_null_test` had been deprecated on the N=5 fixture (Council 4-of-4
  walk-back). On N=11,415 it scored AUROC 0.669 (full) / 0.620 (held-out)
  and was reinstated as the primary signal.
- `cg_dist_score` had been claimed as VALIDATED on N=5 ablation (Wave 8:
  0.700; Wave 9 temporal: 0.708). On N=11,415 it scored AUROC 0.589 (full)
  / 0.545 (held-out) and was walked back to a modestly useful secondary.
- `vig_lambda2` had been claimed as "robustly anti-predictive across
  N=11 and N=1514." On N=11,415 it scored AUROC 0.507 — chance, not
  anti-predictive. The earlier anti-predictivity was N=5 noise counted
  twice.

**The methodology lesson:** AUROC inference at N < 30 positives is
exploratory hypothesis generation, not evidence. Wide CIs allow any
"verdict" to be claimed; the regression-toward-mean explanation always
fits failures, the "real signal" explanation always fits passes. Both
narratives are unfalsifiable at small N.

penfold ships only `rmt_null_test` as primary and `cg_dist_score` as
secondary because those are the two signals that survived N=11,415
validation. Everything else lives in `deprecated/` with a one-paragraph
post-mortem each. Future signals must clear an N≥250 positive validation
before being promoted out of `deprecated/`.

## 4. The caller-bounds gate

The disclosure pipeline has a mandatory gate that fires whenever a draft
patch context contains `size_t` arithmetic, a `memcpy`/`memmove`/`bcopy`
with a computed length, or a widening integer cast. The gate refuses to
emit a disclosure unless the researcher has filled in a `CALLER-BOUNDS
ANALYSIS` field with four sub-fields:

1. **Call sites enumerated.** Every caller of the function.
2. **Per-call upper bound.** The provable maximum value of the
   length-shaped argument at each call site.
3. **Post-subtraction check, if any.** Any `if (X > CONST)` or `X =
   MIN(X, CONST)` post-check that further bounds the value.
4. **Verdict.** One of: `TRULY-UNBOUNDED`, `BOUNDED-BY-CALLER`,
   `BOUNDED-BY-POSTCHECK`, `DESIGN-INVARIANT`.

Only `TRULY-UNBOUNDED` allows the disclosure to emit. The other three
verdicts close the candidate as a false positive.

The helper `penfold.disclose.caller_bounds_detector` enumerates call
sites, length-shaped arguments, and visible post-checks via regex sweep,
emitting JSON. It is a surfacing aid (recall-prioritised), not a solver —
the human reads the JSON and decides the verdict.

The provenance of this gate is two AntiGrav-era false-positive
disclosures that surfaced in the campaign's review pass. Without those
failures the gate would not exist; with them it is now load-bearing on
every disclosure that leaves the lab. Methodology that does not
acknowledge the failures that shaped it is methodology that has not
learned.

## 5. Practical workflow

A clean penfold hunt looks like this:

1. Extract a corpus with `penfold.recon.libclang_extractor` (or use a
   pickled corpus you trust).
2. Score it with `penfold.recon.hunt_rmt_null` for speed, or with
   `penfold.recon.rmt_null_test` for a proper Monte Carlo null on a
   single candidate.
3. Optionally fuse with `penfold.recon.cg_dist_score` as a secondary
   signal.
4. **Human audit of the top 30.** Most will be boilerplate (sorting,
   red-black trees, comparison functions). Excluded patterns are listed
   in the `hunt_rmt_null` source. The audit is judgement work.
5. For a candidate that survives audit, generate a `*_verify.c` skeleton
   with `penfold.harness.harness_gen`, fill the TODOs, build under ASAN.
6. If ASAN reports a clean hit, run `penfold.verify.frame_check` against
   the *shipped binary* (not the harness binary) to decide whether the
   OOB reaches a control-flow-relevant slot.
7. If `frame_check` says `VULNERABLE`, consider live testing with
   `penfold.harness.bsd_pwn`. If it says `DEFANGED`, the finding is a
   hardening-class note, not a vulnerability disclosure.
8. Draft with `penfold.disclose.disclosure_template`. Pass the
   caller-bounds gate. Run `penfold.disclose.hallucination_check`.
9. Only then send.

The orchestrator (`penfold.orchestrator.mkii_run`) keeps a JSON state
file so a hunt can be paused and resumed across sessions, and so every
gate verdict has a durable record.

## 6. What success looks like

The campaign that produced penfold disclosed four bugs (OSPFD-001,
OSPF6D-001, SNMPD-001, EIGRPD-001) over thirteen days. Three are now
fixed in OpenBSD -current. None were RCE. The campaign also produced
roughly twelve source-confirmed but live-negative defects, each of which
became a datapoint for the absorption catalogue rather than a
disclosure.

A 4-of-13 conversion from source-UB to disclosed bug is, on this
methodology, a healthy ratio. A higher ratio would suggest insufficient
gating. A lower ratio would suggest the ranker is misfiring. Future
campaigns should target similar ratios and treat sharp departures as a
signal to inspect either the ranker or the gates, not to celebrate or
despair.
