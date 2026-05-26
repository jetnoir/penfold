# Mk II Pipeline — FAQ

Questions that have actually come up during the campaign, with the answers we've converged on. Direct prose, written in the researcher's voice.

---

## Q1. Why is N >= 30 positives the floor for AUROC inference?

Below 30 positives, the standard error on AUROC is so wide that any "result" sits inside the noise. At N=5 the 95% CI on a point estimate of 0.70 typically straddles 0.40 to 0.95 — useless. Pre-registration doesn't save you, blind splits don't save you, careful ablations don't save you. The arithmetic just doesn't support a verdict.

Wave 10 forced this lesson with N=270 positives in an N=11,415 corpus. Multiple "validated" signals collapsed to chance. Multiple "deprecated" signals turned out to be the best we had. Everything below 30 was hypothesis-generation that we mislabelled as evidence. Treat anything under that threshold as a sketch, not a finding.

---

## Q2. Why does source-level UB not predict live exploitability on OpenBSD?

Because the OpenBSD toolchain and runtime absorb a lot of source-level undefined behaviour before it reaches user-controllable territory. Stack canaries (the XOR-with-retaddr scheme at [rbp-8] on amd64), PAC on arm64, generous frame slack from the compiler's allocation discipline, application input bounds applied before the buggy code is reached, always-allocated buffers that turn theoretical OOB into in-bounds writes — these stack up.

Paper 5's empirical result: 13 source-confirmed UB defects, exactly 1 of which (EIGRPD-001) was live-exploitable on the shipped binary, and even that is DoS-only. The other 12 are absorbed by one of four mechanisms (stack layout, always-allocated buffer, application input bound, PAC+canary). Source UB is a candidate, not a verdict. The deciding step is disassembly of the running binary, not the source review.

---

## Q3. Why is "fatalx-from-wire" a class rather than a single bug?

Because the same primitive — a wire-controlled input triggering an unrecoverable assertion that calls `fatalx()` or `fatal()` — shows up across many daemons (smtpd, snmpd, slaacd, dhcp6leased, ospfd) at unrelated source sites. They share the property that a single packet from an unauthenticated peer kills the daemon. The fix discipline is the same for all of them: validate length/type before assert. The disclosure framing should be the same. The CVSS calculation is the same.

Treating them as a class means one hardening note can cover many sites and the maintainer can sweep the pattern with one audit. Treating them as N separate bugs duplicates the report writing and gives the maintainer N times the triage cost for one structural fix.

---

## Q4. Why does it matter which list (bugs@ vs security@) you send to?

`bugs@openbsd.org` is the **public** list — archived on marc.info, indexed by search engines, readable by anyone on day one. `security@openbsd.org` is **embargoed** — read by Theo and a small group, used for pre-disclosure coordination so a fix can be staged before the world sees the exploit.

If you send a working PoC to bugs@ thinking it's the embargoed address, you have just publicly disclosed a zero-day. Defense-in-depth notes (no exploit, hardening only) are fine on bugs@. Anything with a working primitive belongs on security@. Read the To: line before you hit send. Every time.

---

## Q5. What was the Council 2-of-4 bias warning and why was it load-bearing?

On 2026-05-25 the Council split 2-of-4 on whether the chat-assistant was confirming its own bias around `cg_dist_score` validation. ChatGPT and DeepSeek-fresh said yes — the framing was too convenient, the energy pivoted around a single AUROC of 0.661 with a CI barely excluding 0.5, the desire for a positive result after six failures was palpable. Grok and Gemini said no.

It was load-bearing because it was the only structural check on the chat-assistant's own reasoning. The chat-assistant treated it as a minority view and proceeded. The Wave 10 N=11,415 re-run then collapsed the contested framing. The 2-of-4 were right.

Lesson: a Council split is a signal, not noise. Treat a 2-of-4 dissent on a bias question as 50-50 likely-correct, not as outvoted. If two reviewers in four say "you're fooling yourself," build the bigger corpus before continuing.

---

## Q6. Why must agents use nohup not bg-and-exit?

Because a backgrounded subprocess inherits its parent shell's session. When the agent exits — voluntarily, on tool-budget exhaustion, or on rate-limit — the session dies and takes the child with it. The agent's "Python is alive, monitor it" message then becomes a lie that nobody catches until you come back 15 minutes later to find no output.

`nohup cmd >log 2>&1 </dev/null & disown` detaches the child from the session. It survives the agent's exit. Equivalently, dispatch the long-running work from the owning interactive session with `run_in_background: true` so the parent (not the agent) owns the process. Either way, verify with `ps -ef | grep <name>` showing a PPID that is NOT the agent's shell before marking the task done.

---

## Q7. What did the AntiGrav-era false claims teach us?

That AI-assisted source review without independent verification against actual upstream code produces plausible-looking nonsense at a rate that will burn your relationship with maintainers. The worked example is `OPENBGPD_community_ext_add_WITHDRAWAL.txt`: a confident OOB-write claim with a "patch" referencing a constant that doesn't exist in the codebase, "22 unique SIGSEGV crashes" sourced from an AFL run that was actually against an unrelated macOS ImageIO harness, and a Python PoC that was never written.

The lesson: every disclosure passes through `prior_art_check` AND a manual read of the actual current upstream source AND a confirmation that any cited PoC/AFL artifact exists on disk with the right banner, before send. No exceptions. The `hallucination_check` stage of the disclosure pipeline exists for this and is non-optional.

---

## Q8. What is `rmt_null_test` actually measuring?

It's a size-stratified empirical null test on the function's CFG spectral properties. For a function of size N, it asks: where does this function's algebraic connectivity (lambda2) sit relative to the distribution of lambda2 for all other functions of size N in the corpus? Functions that are unusual for their size — particularly those with lower-than-expected connectivity given how big they are — score higher.

It is NOT measuring algebraic connectivity directly (that would just measure size, which is why `rmt_score_nb` collapses). It is measuring the residual after controlling for size. At N=11,415 with size-stratification it scores AUROC 0.620 held-out across 10 of 11 bug classes — the strongest single signal we have. The exception is `double_free`, where it's flat.

---

## Q9. Why did `bayes_fuse` v1/v2/v3 all get dropped?

v1 fused signals that included `rmt_null_test` deprecated, before we knew it was the best signal. Built around the wrong primary. v2 was rebuilt around `cg_dist_score` as primary, which Wave 10 collapsed to AUROC 0.512 on its own design-target positives — also the wrong primary. v3 tried to add a BugClass categorical that wasn't statistically supported at N=270 — the per-class cell sizes were too small to fit reliably and the model overfit.

The lesson: fusion is only worth doing when you have multiple signals that are each independently validated at N >= 30, and a corpus big enough to support the categorical breakdown. We're not there yet. The current production setup is `rmt_null_test` standalone as the primary ranker, with `cg_dist_score` available as a modestly useful secondary in the rare case where the primary ties.

---

## Q10. Why is `refactor_regression` "niche" rather than primary?

Because it's measuring a specific narrow thing — "this function changed in shape recently and is now structurally similar to a known historical bug" — and that condition is rare. When it fires it's high-precision. When it doesn't fire, that's most of the time, and the absence carries no information. A primary ranker has to give a usable score on every function in the corpus. `refactor_regression` only gives a usable score on the small subset that recently changed.

It earns its keep as a "look here first" badge on the ranker output, not as the score you sort by. Same role as a security advisory tag on a CVE database — useful flag, not a primary key.

---

## Q11. When should I run hunt mode vs go straight to a known target?

Go straight to a known target when you have a specific hypothesis: "I think there's an applymask-family bug in eigrpd because I saw the pattern in ospfd." That's directed audit. The pipeline tools (frame_check, fingerprint_locate, harness_gen) are at their best when you already know what you're looking for.

Run hunt mode when you've just absorbed a new corpus (e.g. a fresh OpenBSD release) and want to surface candidate functions without a prior hypothesis. The ranker's job is to cut a 10,000-function corpus down to 20 candidates worth reading. Hunt mode is exploratory; expect a low hit rate (most candidates won't be bugs) and budget accordingly.

Mixed mode — running the ranker on a daemon you have a hypothesis about — is fine and often catches things the manual hypothesis missed. But don't pretend an unguided hunt is going to find a directed bug class quickly.

---

## Q12. What's the difference between pre-registered re-instatement bands and just re-running a test?

A pre-registered band is a commitment made BEFORE running the new experiment about what result would change the verdict. "If `rmt_null_test` crosses AUROC 0.55 with CI lower bound > 0.50 at N approximately 276, we walked it back too early." The threshold and the action are set in writing in advance.

Just re-running the test invites motivated interpretation: the result comes in, the researcher rationalises whatever they see. With a pre-registered band, the rationalisation is foreclosed — the result either clears the bar or it doesn't, and the next action is predetermined.

The Wave 10 re-instatement test was the first time in the campaign that the methodology caught its own error cleanly, and that only happened because the band was set in writing the night before. Use this discipline for every signal validation from now on.

---

## Q13. Why compile-test patches on real hardware before submitting?

Because OpenBSD's headers and warning posture differ from Linux's in ways that bite specifically at patch-submission time. `nitems()` lives in `<sys/param.h>` on OpenBSD. `MINIMUM()` warns on mixed signedness with `-Wsign-compare`. `strlcpy`/`strlcat` are first-class and the maintainer will ask why you used `strncpy`. None of this shows up until you compile on the real target.

DHCPLEASED-001 got rejected on a `nitems()` undeclared warning that would have taken 30 seconds to catch with `cc -Wall -Wsign-compare` on madHatter. Instead it cost a round-trip with the maintainer and made me look careless. Discipline: every patch compiles cleanly on the real OS with `-Wall -Wsign-compare`, the warning count is diffed against unpatched, and the resulting binary passes a semantic test (the same input that triggered the bug now behaves correctly) BEFORE the patch goes to the list.

---

## Q14. How do you know a hunt candidate is real vs a false positive?

A candidate is real when it survives the full chain: source-level UB confirmed by manual read AND a harness reproduces the UB under ASAN AND the disassembly of the stock shipped binary shows the OOB end falls past a critical slot (canary, return address, PAC-protected LR) AND a live PoC reaches the function with the bad input AND the daemon either crashes deterministically across 3 runs OR you can demonstrate the primitive class (DoS / write-what-where / RCE-chain).

Anything short of that is "candidate, not finding." Source UB alone is a candidate (Paper 5: 12 of 13 such candidates are live-negative on shipped binaries). ASAN-positive harness alone is a candidate (the harness frame layout often doesn't match the shipped binary). Disassembly verdict alone is a candidate (you still need to reach the function). The whole chain is what makes a finding.

If any link breaks, the honest output is `FRAME-DEFANGED-BY-*` or `REQUIRES-LIVE-TEST`, not "exploitable."

---

## Q15. What's a "caller-bounds gate" and why is it mandatory now?

It's a gate in `disclosure_template.py` that fires whenever the draft patch context contains `size_t` arithmetic, a `memcpy`/`memmove`/`bcopy` with a computed length, or a widening integer cast. It refuses to emit the disclosure unless the researcher has filled in a `CALLER-BOUNDS ANALYSIS` field with four sub-fields (call sites enumerated, per-call upper bound, post-check if any, verdict) and the verdict is `TRULY-UNBOUNDED`. The helper `penfold/disclose/caller_bounds_detector.py` enumerates call sites, length-shaped arguments, and visible `if (X > CONST)` / `X = MIN(X, CONST)` post-checks via regex sweep, emitting JSON. It's a surfacing aid (recall-prioritised), not a solver — the human reads the JSON and decides the verdict.

It's mandatory now because of the unbound rmt_null_test hunt on 2026-05-25. Three candidates with plausible-looking `size_t` arithmetic surfaced: `az_nsec_wildcard_denial` (integer overflow before stack-buffer memmove), `addr_to_nat64` (loop index into 16-byte IPv6 array with only log_assert as guard), `synth_dname_msg` (size_t underflow driving a memcpy length). Surface-level the patterns are real. Caller-level all three collapsed: cenmlen is always a zone-parsed DNS name ≤255 bytes, nat64_prefixnet is config-validated to {32,40,48,56,64,96}, and the underflowed synth_dname newlen survives only as a value near SIZE_MAX which the very next `> LDNS_MAX_DOMAINLEN` check catches deterministically. Three would-be disclosures, three FPs, caught by caller-bounds analysis before any went out.

The pattern is the AntiGrav failure mode in a new guise: AntiGrav was AI-assisted source review without verification against upstream; this is structural-ranker recall mistaken for precision. `rmt_null_test` finds shapes worth a human read — that's its job. Promoting a shape to a disclosure without enumerating the callers and their bounds is the precision step skipped. The gate forces the step. The `--legacy-skip-gate` flag exists for drafts predating the gate; every use is logged and reviewed.

See `findings/HUNT_UNBOUND_PRIORART_CHECK.md` for the worked 3/3 example, `MAINTENANCE.md` §11 for the failure-mode catalog entry, and `OPERATIONS.md` §4.5 for the run-book step.

---

## Q16. What's next for the pipeline after Wave 10?

Three concrete next steps.

First, rebuild fusion (Wave 11) around `rmt_null_test` as the validated primary and `cg_dist_score` as a secondary, dropping the BugClass categorical until corpus N supports it. Hold the result to the same N >= 30 positive, held-out CI discipline that caught the Wave 10 errors.

Second, finish the pipeline tools that are still unbuilt: `harness_gen.py` (Priority 3 from PIPELINE_EVOLUTION.md), `bsd_pwn/` shared live-test library (Priority 3), `disclosure_template.py` (Priority 4), `hallucination_check.py` as a first-class tool not a sub-agent (Priority 5), and the `mkii_run.py` orchestrator (Priority 6).

Third, the pivot Stuart has flagged for Sept-Oct 2026: privacy/compute research on OpenBSD vmd, GDPR/Article-32 territory, potentially NLnet PTE / Sovereign Tech Fund funding paths. The bug-finding pipeline is mature enough that it can keep running in the background while the next research direction starts. See the `future_work_privacy_compute.md` memory entry for the five concrete angles.

---
