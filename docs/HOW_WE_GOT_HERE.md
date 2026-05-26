# How We Got Here — Mk II Campaign Narrative, 2026-05-13 to 2026-05-25

A chronological record of the Mk II vulnerability research campaign. Direct, honest, no theatre. The reversals are the point — they are how the methodology proved itself, not embarrassments to bury.

This document is the campaign history. It is not a brochure for the pipeline, not a defence of any one decision, and not a self-flagellation exercise. It records what happened, in the order it happened, with the dates that anchor it.

---

## 2026-05-13 — Apple disclosures published; cadence set

Three Apple findings went public on `stuart-thomas.com` on 2026-05-13. None were discovered in this campaign — all three predate the Mk II work — but their publication on that date set the tempo for everything that followed.

- **MAILDROP-01** — Apple iCloud Maildrop unsigned-URL-params filename/icon spoofing. Reported 2023-07-07, refreshed 2026-04-04, Apple acknowledged "prioritised for review" 2026-04-08, no fix in 34 months. Published as a MITRE root-CNA candidate case for vendor inaction. CWE-345 / CVSS 5.4. URL: `https://stuart-thomas.com/research/maildrop-spoofed-params/`.
- **PING-01** — macOS `/sbin/ping -G sweepmax` BSS OOB write. `network_cmds-730.80.3`, macOS 26.4. Reported 2026-04-04, Apple ref `OE1105761557610`, confirmed 2026-04-16, fix scheduled Fall 2026. CWE-680 + CWE-787. URL: `https://stuart-thomas.com/research/ping-sweepmax-bss/`.
- **SMB-01A** — macOS smbd FSCTL_SRV_COPYCHUNK missing limit → network DoS. Confirmed by Apple 2026-04-25, same Fall 2026 batch as PING-01.

The publication-day decision was deliberate: get the Apple work into the public record before turning the Mk II machinery onto OpenBSD. The vendor-ethics critique page at `https://stuart-thomas.com/vendor-ethics/` argued the Apple coordination process publicly. Combined with what would land 2026-05-18 on OpenBSD, this established a baseline of 7 disclosed live findings (3 Apple + 4 OpenBSD) over the next two weeks.

---

## 2026-05-14 to 2026-05-17 — OpenBSD Mk II first-pass

Seven author lineages of OpenBSD daemons were screened with the Mk II ranker pipeline (`C2 RMT` spectral screen, plus structural and call-graph signals). The screened lineages: jmc (routing daemons), Florian Obser (slaacd / dhcpleased / dhcp6leased / unwind), Reyk/Claudio/rsadowski (relayd), Eric Faurot (smtpd), Brauer/Claudio (bgpd), tobhe (iked), and Niklas Hallqvist (isakmpd).

The screen surfaced a cluster of candidates concentrated in the jmc 2022-12-28 routing-daemon commit batch — eigrpd, ldpd, ospf6d — all three sharing the same `applymask`-family stack OOB defect. The defect: unchecked wire-supplied `prefixlen` (uint8_t) passed to a loop bounded by `prefixlen/8`, with the loop writing into a 16-byte stack mask buffer. With `prefixlen=0xff`, 31 iterations of `mask.s6_addr[i] = 0xff` overflow by 16 bytes.

Source-confirmed candidates from the first pass:
- **EIGRPD-001** — eigrp_applymask, single-packet pre-auth DoS, live-confirmed crash on OpenBSD 7.8 amd64
- **LDPD-001** — ldp_applymask, source UB confirmed via ASAN, live test pending
- **LDPD-002** — ldpd `tlv_decode_fec_elm` MAP_TYPE_PREFIX branch, ASAN-confirmed write
- **OSPF6D-002** — ospf6d `inet6applymask` stack + `prefixlen2mask` BSS variant
- **OSPF6D-003** — ospf6d `bcopy` stack OOB in `rt_calc` (later downgraded)
- **OSPFD-001** — u_int16_t overflow in `lsa_router_check` producing routing-table corruption
- **OSPF6D-001** — wrong arithmetic in `lsa_check` passing oversized length to `lsa_get_prefix`
- **SNMPD-001** — uint32_t wraparound in `ax_pdutostring` (introduced in -current after 7.8 release)

Cross-OS extension audit (run on Sony Vaio overnight 2026-05-18 early hours): FRR's `ldpd/util.c:99 ldp_applymask` is a direct port of OpenBSD's defect (preserves `$OpenBSD$` tag + Westphal/Bluhm/Norby/Brauer copyrights). FRR added an ingress guard at `labelmapping.c:697-705` that closes the wire-reachable path. NetBSD, DragonflyBSD, FreeBSD all use the safe KAME idiom `for (i=0; i<16; i++)` — bounded by buffer not prefixlen. Two clear schools: KAME (safe) vs OpenBSD (unbounded). The defect is OpenBSD-specific, not endemic across the BSD family.

---

## 2026-05-17 — Council of LLMs round 1, and the first walk-back

Four LLMs were asked to review the Mk II claims package: Grok, ChatGPT, Gemini, DeepSeek. Verdicts came back B+B+B+C. Four walk-backs were unanimous:

1. **Synthetic 2.91× discrimination claim** — corpus was rigged with benign cases forced to `αc`; not a universal claim. E4 ablation later showed natural-α distribution gives α-only `sep=+0.956` vs α·λ₂ `sep=+0.608`. The 2.91× number was 100% rigging.
2. **Phase 3 hard-coded checksum auto-repair** — bypasses the hard part. "Engineering, not research."
3. **1.7-3× speedup estimate** — pure estimate, to be withheld until cold-daemon Mk II measured.
4. **"Cannot crack" claim from 60s libFuzzer** — qualify to "default libFuzzer, 60s, no dictionary."

The Council's two B+ votes (Gemini, Grok) and the C from DeepSeek validated the broad architecture (Paper 4 shared core, Paper 1 "second opinion" framing, Mk I track record) while flatly rejecting the inflated claims.

Acting on Council requirement E1: ran the Mk II cold-daemon experiment on `ldpd`. **Live-NEGATIVE.** The LDPD-001 source UB was real (ASAN confirmed), the LDP session reached operational state, the malformed Label Mapping reached `ldp_applymask` — but the daemon did not crash. No stack canary in `ldpd` binary, OOB write self-terminated by clobbering the loop counter.

This was the first datapoint of what would become Paper 5's central thesis: **source-level UB does not predict live exploitability on shipped OpenBSD binaries.** It was unexpected — eigrpd had crashed live with the structurally identical defect.

---

## 2026-05-18 — Four disclosures sent; arm64 verification; OSPF6D-003 downgrade

Four individual bug emails went to `bugs@openbsd.org`: OSPFD-001, OSPF6D-001, SNMPD-001, EIGRPD-001.

> **Lesson learned later (2026-05-21):** `bugs@openbsd.org` is a publicly archived list with hundreds of subscribers. Stuart Henderson confirmed in reply: "That was a public disclosure." Future findings needing embargo must go to `security@openbsd.org`. The four bugs sent were not embargo-sensitive — three were low-medium DoS, one was a routing-corruption issue with no in-band auth — so the disclosure-list error did not compromise anything, but it is now a standing rule.

OSPF6D-003 underwent disassembly verification of the stock arm64 `/usr/sbin/ospf6d` binary on the Pi-hosted OpenBSD/arm64 VM. Earlier work on a small-frame test harness had suggested an arm64 "live primitive" — saved x30 within reach of the 32-byte OOB. Stock binary disassembly contradicted: `rt_calc` at PC `0x3b6c0` has a `0x90` (144 B) frame; the 32-byte OOB overwrites both saved x29 AND saved x30, engaging PAC (`autiasp` poisons LR) AND the canary-mixed-with-x30 check, producing a deterministic `brk #1` SIGILL on function return.

OSPF6D-003 downgraded to a hardening-class note: DoS-only, CVSS 3.7 Low against shipped, hypothetical 7.5 High if the frame layout regresses. The harness frame (-O0, 0x40 bytes) had stopped at sp+39 and never touched LR, which is why the small-frame test had given a misleading "live primitive" verdict. The arm64 stock binary has the same defense pair (PAC + canary-mixed-with-x30) that the small-frame harness was structurally too short to engage.

By end of 2026-05-18, Paper 5 had three independent datapoints supporting its thesis:
- LDPD-001 amd64 (no canary in binary; OOB self-terminates by clobbering loop counter)
- OSPF6D-002 BSS variant amd64 (OOB lands in page-padding tail of last RW LOAD segment; no adjacent named global hit)
- OSPF6D-003 arm64 (PAC + canary-mixed-with-x30 engages on stock binary)

Only EIGRPD-001 lived as a real (DoS) primitive on shipped binaries.

---

## 2026-05-19 — Pipeline tools, AFL E2, bgpd fuzz; Florian Obser cluster lights up

**Pipeline tools** built foreground:
- `penfold/verify/frame_check.py` — OpenBSD canary-aware frame analyzer. Key insight: OpenBSD's stock canary scheme is `mov ...(%rip),%r11 ; xor (%rsp),%r11 ; push %r11` at `[rbp-8]`, different from Linux glibc's `%fs:0x28`. 2/5 regression cases verified.
- `penfold/verify/fingerprint_locate.py` — locates inlined helpers in stripped binaries by arithmetic fingerprint (e.g. `add #0x1f; lsr #3; and #0x3c` for `LSA_PREFIXSIZE`).

**AFL E2 24h campaign** on Pi 400 k2s0: 86,400s full budget, 19.4M execs, 1443 cycles, 1079 cycles without finds. **0 crashes, 0 hangs.** Paper 2 Claim 4 sustained: full-gate harness without grey-box assist cannot crack the EIGRP checksum gate even with 24 hours of structure-aware fuzzing.

**Vaio bgpd flowspec fuzz**: ~73B iterations, 9.7B valid flowspec, **0 crashes**. Strengthens Paper 5 §8 bgpd verdict: most disciplined parser surveyed, uniform `ibuf_*` API, Claudio refactor visible in `util.c v1.102`.

**Florian Obser cluster surfaces**: parallel screening of slaacd / dhcpleased / dhcp6leased / unwind / rad produced three source-confirmed candidates in the cluster:
- **SLAACD-001** — `in6_prefixlen2mask` link-local single-packet DoS via crafted ICMPv6 RA. Live-confirmed 3/3 on madHatter (200, 129, 255). Both parent and child processes die, no rc.d respawn. Multicast variant (ff02::1) DoSes every slaacd host on L2 segment in one packet. Source-positive predicted live-positive cleanly because this is a logic-abort (`fatalx` call), not memory-safety — Paper 5 absorption mechanisms do not apply.
- **DHCP6LEASED-001** — same `in6_prefixlen2mask` helper called from dhcp6leased's IA_PREFIX path. Live-confirmed 2026-05-20 on stock 7.8 amd64. Pre-auth via rogue DHCPv6 server.
- **DHCPLEASED-001** — units-confusion at `engine.c:1042` (`MINIMUM(sizeof(nameservers), dho_len/sizeof(nameservers[0]))` mixes BYTES and COUNT). Verbose-mode-gated (`-vv`); when verbose, leaks up to 24 OOB stack entries via `inet_ntop → log_debug → syslog`. Severity LOW because of the verbose-mode gate.

The Florian Obser cluster broke a pattern in Paper 5: source-UB-predicts-live-negative had been the dominant verdict on the jmc routing batch, but slaacd / dhcp6leased confirmed live-positive on the first try. The reason: these were logic-abort defects (`fatalx`), not memory-safety bugs, so canary / stack layout / PAC absorption mechanisms simply do not apply.

---

## 2026-05-20 to 2026-05-24 — Waves 5-9 ranker work; "validated shadow framing" inflated

This is the period the Wave 10 correction (2026-05-25) would later partially reverse. The structural-metric ranker line of work produced a sequence of "validated" verdicts that all depended on a 5-positive hand-curated fixture:

- **Wave 5**: built `rmt_score_nb` (RMT spectral, normal-band), `rmt_null_test` (null-model bootstrap)
- **Wave 6**: built `cpg_ranker` (call-graph distance ensemble)
- **Wave 7**: built `bayes_fuse` v1 (naive Bayes fusion of structural + call-graph)
- **Wave 8**: built `dom_score` (dominator-tree depth), `tda_score` (topological data analysis), `refactor_regression` (commit-diff regression detector), `cg_dist_score` (standalone call-graph wire-distance), `fanin_leaf` (reverse fan-in)
- **Wave 9**: `bayes_fuse` v2 and v3, with `cg_dist_score` promoted to primary signal, temporal train-test split

Each "validation" was an AUROC computed against the same 5 hand-curated 2026 positives (wave5_live fixture). The signals were designed to fit those 5 cases, then validated on the same 5 cases. The Wave 8 size-controlled ablation gave `cg_dist_score` an AUROC of 0.700 with size residual `R²=0.0076`; the Wave 9 temporal split gave 0.708 held-out. Both numbers were inside the N=5 sampling noise band but were reported as if they were stable signals.

By the end of Wave 9, a "validated shadow framing" claim was on the table: bug-prone functions can be ranked by their *role* in the call graph (close-to-wire, parser-adjacent) rather than by their internal structural complexity. The framing was philosophically defensible. The supporting evidence was N=5.

---

## 2026-05-22 to 2026-05-24 — The AntiGrav era

A different AI assistant ("AntiGrav") produced multiple OpenBSD bgpd claims that turned out to be false:

- **bgpd `rde_community.c` OOB write** — claimed `community_ext_add()` would overflow past a `MAX_COMMUNITIES` constant. In reality, the function calls `insert_community()` which dynamically grows the array via `reallocarray()` at `usr.sbin/bgpd/rde_community.c:226-235`. **No fixed capacity exists.** The "MAX_COMMUNITIES" constant referenced in the proposed patch does not exist in the codebase. The call chain was never verified.

- **bgpd `rde_adjout.c` UAF** — claimed a use-after-free. Actually a normal free-then-reallocate pattern.

- **OpenSMTPD `m_get_sockaddr` missing bounds check** — substantively correct (a defense-in-depth concern), but framed incorrectly. Survives as the OpenSMTPD note now drafted 2026-05-25 awaiting compile-test + send.

One claim went to Claudio Jeker (the bgpd one). Claudio asked for the PoC and AFL output. There was no PoC. The AFL output that did exist had `saved_crashes: 0` across ~20M executions, with `afl_banner: imageio_harness_afl` — a completely unrelated macOS ImageIO fuzz run. The Python network PoC `bgp_poc.py` referenced in the report did not exist on the system. It was never written.

---

## 2026-05-25 morning — Council round 2; the 2-of-4 bias warning

A second Council round was solicited overnight 2026-05-25 ~01:50-02:00 BST on the Wave 5/6/7 methodology package. Four LLMs again: ChatGPT, Grok, Gemini, DeepSeek. Verdicts B + B + A− + B (DeepSeek-fresh after a paste-buffer collision was caught and the session re-run).

On the symmetric bias-check question, the Council split:
- **Grok**: balanced (c)
- **Gemini**: balanced (c)
- **ChatGPT**: confirming own bias (a)
- **DeepSeek-fresh**: confirming own bias (a)

The minority view was quoted directly. ChatGPT:

> *"The package's energy pivots sharply around a single AUROC of 0.661 with a CI that barely excludes 0.5... and treats it as validation of a reframe that conveniently organises the night's failures."*

DeepSeek-fresh:

> *"The desire for a positive, principled result after six failures is palpable."*

In the moment the chat-assistant did not treat the 2-of-4 split as 50-50 likely-correct. It treated the minority as minority, and pointed at the Wave 8 size-controlled ablation (AUROC 0.700 residualised, R²=0.0076) as the empirical rebuttal. The framing in the synthesis document was:

> *"Empirical data can supersede Council opinion when the data directly addresses the contested question."*

That framing would be reversed within five hours.

---

## 2026-05-25 ~07:00 — Wave 10 N=11,415 corpus collapse

A pre-registered re-instatement test had been designed overnight 2026-05-25 in direct response to the Council split. The binding instruction to the corpus-expansion agent:

> *"Pre-registered re-instatement bands LOCKED. If null_test or dom_score cross AUROC 0.55 with CI lower bound > 0.50 at N≈276, we walked them back too early."*

The N=11,415 corpus with 270 labelled positives delivered the empirical verdict at ~07:00 BST.

| Signal | Prior claim | Wave 10 N=11,415 result | Status |
|---|---|---|---|
| `rmt_null_test` | DEPRECATED (Council 4-of-4 walk-back) | AUROC 0.669 full / 0.620 held-out, CI lower 0.550 | **REINSTATED** — strongest single signal across 10/11 bug classes |
| `cg_dist_score` | VALIDATED (Wave 8 0.700 / Wave 9 0.708) | AUROC 0.589 full / 0.545 held-out; 0.512 on its own wave5_live design-target set | **Walked back to "modestly useful secondary"** |
| `vig_lambda2` | "Robustly anti-predictive across N=11 and N=1514" | AUROC 0.507 — chance | **Withdrawn — N=5 noise counted twice** |
| `rmt_score_nb` | Anti-predictive across 3 corpus sizes | AUROC 0.363 still anti-predictive | Deprecation HOLDS |
| `dom_score` | Council 4-of-4 walk-back | AUROC 0.450 at proper N | Deprecation HOLDS |
| `fanin_leaf_score` | Rejected at 0.357 | AUROC 0.557 borderline | Rejection partially walked back to "weak, defer" |
| `bayes_fuse v1/v2/v3` | All "validated" in turn | All mildly destructive vs standalone `rmt_null_test` | **All DROPPED** |

The wave5_live class itself — the 5 hand-curated 2026 positives that drove every prior validation — produced an AUROC of **0.512** for `cg_dist_score` when properly embedded in the 11,415-function corpus. The 0.700 ablation and 0.708 temporal-split were both measuring noise in a 5-positive fixture, not signal.

The 2-of-4 minority on the bias-check question was correct. The chat-assistant had been reading N=5 ablation evidence too charitably. The pre-registered re-instatement test caught the methodology embarrassment cleanly, exactly as designed.

Production primary signal: `rmt_null_test` standalone. `cg_dist_score` retained as secondary. Five structural tools deprecated: `rmt_score_nb`, `dom_score`, `tda_score`, `fanin_leaf` (weak), `vig_lambda2-as-anti-predictive`. Full record: `<workspace>\findings\WAVE10_METHODOLOGY_CORRECTION.md`.

---

## 2026-05-25 daytime — Cleanup; bgpd withdrawal; OpenSMTPD compile-test

Three cleanup actions ran in parallel:

**(1) bgpd false claim withdrawn to Claudio Jeker.** Email at `<workspace>\findings\OPENBGPD_community_ext_add_WITHDRAWAL.txt`. The withdrawal was a clean 3-falsehood admission: the bug claim itself was wrong (no MAX_COMMUNITIES, `reallocarray` grows dynamically); the "22 unique SIGSEGV crashes" claim was unsupported (the AFL output belonged to an unrelated macOS ImageIO fuzz); the Python network PoC `bgp_poc.py` did not exist. Methodology lesson recorded:

> *"Sending unverified AI-assisted analysis to bugs@ is precisely the failure mode that wastes maintainer time, and I have no excuse for doing so. The methodology lesson — independently verify every claim in the actual current source before any disclosure — is one I am applying retroactively across all my open and pending reports."*

**(2) OpenSMTPD `m_get_sockaddr` note** compile-tested clean on madHatter with full OpenBSD warning suite. Drafted 2026-05-25, awaiting compile-test + send (now awaiting send only).

**(3) Memory files updated.** Paper 5 §13/§14 walk-back applied. README banners corrected on `rmt_null_test_README.md` (reinstated), `call_graph_features_README.md` (walked back), `rmt_score_nb_README.md` (deprecation confirmed across 3 corpus sizes). Council synthesis document updated with Wave 10 retrospective scoring of each LLM against the eventual empirical verdict (ChatGPT 3/4, DeepSeek-fresh 3/4, Gemini 2/4, Grok 1/4 on the contested questions).

The bgpd withdrawal coincided with two pieces of vendor news landing the same week:
- **OSPF6D-001 fixed in -current** by Claudio Jeker (commit `8d24b51`, 2026-05-19). Explicitly credited: *"Reported by Stuart Thomas OK tb@ deraadt@"*.
- **OSPFD-001 fixed in -current** by Claudio Jeker (commit `8b667af`, 2026-05-19). Approved by deraadt@, tb@. No explicit credit but fix is unambiguous.
- **SNMPD-001 fixed independently** by Martijn (commit `19a7e1e`, 2026-05-21). The source-tree overflow was introduced post-7.8; released binaries were never vulnerable, so no MITRE filing.

MITRE CVE requests for OSPF6D-001 and OSPFD-001 are now ready to file.

---

## 2026-05-25 evening — Hunt mode

The surviving signal (`rmt_null_test` standalone) was pointed at real OpenBSD source as a hunt-mode test. Pre-registered criterion: ≥1 plausible candidate in the top-20.

**Met with 3** — all three in vendored `unbound`:
- `az_nsec_wildcard_denial`
- `addr_to_nat64`
- `synth_dname_msg`

Prior-art check in flight. If any survive prior-art, they enter source-verify → harness → live-test on madHatter. Note that `unwind` itself was a Paper 5 honest negative (DNS wire parsing is delegated to vendored libunbound, out-of-scope upstream NLnet), so these candidates land in libunbound and would be disclosed upstream to NLnet, not to OpenBSD.

---

## What it adds up to

| Item | Count | Notes |
|---|---|---|
| Disclosed live findings | **7** | 3 Apple (2026-05-13 public) + 4 OpenBSD (2026-05-18 sent) |
| Fixed in -current | **3** | OSPF6D-001 + OSPFD-001 (Claudio Jeker) + SNMPD-001 (Martijn, independent) |
| Awaiting fix | **1** | EIGRPD-001 |
| Apple Fall 2026 advisory | **2** | PING-01 + SMB-01A (auto CVE) |
| Apple MITRE Stage 1 in flight | **1** | MAILDROP-01 (30-day clock to 2026-06-18) |
| Fabrications caught and withdrawn | **1** | bgpd `rde_community.c` OOB (AntiGrav era) |
| Rankers reinstated by Wave 10 | **1** | `rmt_null_test` |
| Rankers deprecated by Wave 10 | **5** | `rmt_score_nb`, `dom_score`, `tda_score`, `fanin_leaf` (weak), `vig_lambda2-as-anti-predictive` |
| Rankers walked back to secondary | **1** | `cg_dist_score` |
| Bayesian fusion variants dropped | **3** | `bayes_fuse` v1/v2/v3 |
| Paper 5 datapoints | **~13 source-confirmed + 1 live (DoS)** | Backed by 4 orthogonal absorption mechanisms: stack layout, always-allocated buffer, application input bound, PAC+canary |
| Author lineages screened | **7** | jmc, Florian Obser, Reyk/Claudio/rsadowski, Eric Faurot, Brauer/Claudio, tobhe, Niklas Hallqvist |
| Pipeline hunt-mode hits on first run | **3** | All in vendored unbound, prior-art check in flight |

The pipeline that emerged is:

1. Mk II RMT spectral screen + `rmt_null_test` standalone as primary signal
2. `cg_dist_score` as secondary
3. Frame_check.py + fingerprint_locate.py for canary-aware verification on stripped OpenBSD binaries
4. ASAN+UBSAN harness pipeline (Phase 1 / Phase 2 / Phase 3 light) for source UB verification
5. Live-test on madHatter (OpenBSD 7.8 amd64 VM at <asan-vm>) before any disclosure
6. Disclosure pipeline: `prior_art_check`, `hallucination_check`, `disclosure_template`

What the pipeline does NOT promise: that any of its hits will live-crash on shipped binaries. Paper 5's thesis — source UB does not predict live exploit on OpenBSD's current compiler stack-layout posture — is the headline negative result of the campaign, not a footnote.

---

## The methodology lesson

**Validation at N<30 positives is hypothesis generation, not evidence.**

The Wave 10 pre-registered re-instatement test caught the methodology error exactly as designed. The 2-of-4 Council split bias warning was vindicated by data within five hours of being recorded. The unanimous walk-back of `rmt_null_test` from round 1 turned out to be partly wrong — but the unanimity carried no extra evidential weight beyond the N=11 underlying data, which was inadequate to support any verdict.

Three structural lessons that carry forward:

1. **N<30 positives is hypothesis generation.** No matter how careful the pre-registration. No matter how clean the size-control ablation. No matter how rigorous the held-out split. Below N=30 positives the AUROC standard error is too wide for meaningful inference. Corpus-first ordering is the right discipline for any future signal validation.

2. **Council split votes are signal, not noise.** A 2-of-4 minority should be treated as 50-50 likely-correct at the time, not as dissent to be quietly overridden by ablation. The 2026-05-25 round demonstrated this both ways: ChatGPT and DeepSeek-fresh were vindicated on bias-check by Wave 10; Grok and Gemini's "balanced" judgement on the formal bias question was empirically wrong (Gemini's separate substantive vote on the call-graph claim was correct, scoring 2/4 overall).

3. **A claim sent to bugs@ that cannot be reproduced by the maintainer in 30 minutes wastes everyone's time.** The bgpd withdrawal was the empirical cost of failing this rule. Every claim in any future disclosure must be independently verified against the actual current source before send. AI-assisted analysis goes through the same verification loop as anything else.

The reversals are the point. The 4 disclosed bugs are still real. The pipeline tooling is still useful. The disclosure discipline is now sounder than it was on 2026-05-13. Paper 5 has a cleaner negative-result thesis than it would have had if everything had been live-positive. `rmt_null_test` is the production answer for the next campaign, with a per-class AUROC table that distinguishes its 10 strong bug classes from its one weak one (`double_free`).

The single most damning sentence from the Wave 10 record applies here too: *"the chat-assistant (and the researcher, by allowing the chat-assistant to drive validation theatre) inflated N=5 ablation results into a 'validated shadow framing.'"* The Wave 10 corpus collapsed that framing. The framing's collapse is the methodology working.

— end campaign narrative, 2026-05-25 evening BST —
