# Mk II Pipeline — Maintenance & Failure-Mode Catalog

Each entry is a failure observed at least once in this campaign. Format: **Symptom**, **Root cause**, **Fix**, **Prevention**. New failures append here as they're seen.

---

## 1. Joern API drift across versions

**Symptom.** A query script that worked last week now throws `error: missing argument for parameter projectName of method importCpg`, or `value method is not a member of`, or shadows a `param` identifier with a Joern built-in.

**Root cause.** Joern's Scala API is not stable across point releases. 4.0.547 (current) changed `importCpg` arity, retitled some traversal accessors, and added reserved names that collide with common local variables (`param`, `call`, `method`).

**Fix.** Pin the Joern version per query script in a header comment (`// Tested: joern 4.0.547`). When a script breaks after upgrade, diff `joern --version` output and read the upstream changelog before editing the script. Rename local `param` -> `p`, `call` -> `c`, etc., to dodge shadowing.

**Prevention.** Wrap every screening query in a small wrapper that prints the Joern version at the top of its output, so old logs are self-identifying. Do not upgrade Joern mid-wave; pin to the version used at the start of a corpus build and only upgrade between waves.

---

## 2. Agent false-completion (background subprocess dies with agent)

**Symptom.** A dispatched agent reports "kicked off the Joern build, Python monitor is running, you can come back in 15 min." 15 min later: no PID, no output file, the build never happened.

**Root cause.** The agent shelled `python build.py &` from inside its own session. When the agent exited (rate-limit, tool-budget exhaustion, normal completion), its child processes died with it. The agent's "alive" check ran in the same dying session and lied by accident.

**Fix.** Long-running work must be started from the owning interactive session, not from a sub-agent. Either:
- Use Bash `run_in_background: true` from the top-level session, OR
- `nohup python build.py >build.log 2>&1 </dev/null &` and then `disown`, explicitly.

After dispatch, the agent (or you) must verify with `ps -ef | grep build.py` showing a PPID of 1 (or systemd) — not the agent's shell PID — BEFORE marking the task done.

**Prevention.** Agent prompts that include long-running work should bake in the verification step: "run `ps -ef | grep <name>` and paste the line; if PPID is your shell, restart with nohup." Don't trust an agent's "it's running" without the ps output.

---

## 3. CRLF line endings break OpenBSD make/cc

**Symptom.** `cc` on OpenBSD emits cryptic syntax errors at lines that look fine in the editor; `make` complains about missing separators; lex/yacc files refuse to compile.

**Root cause.** Source was tarred or scp'd from Windows. Windows tar (and some git configs) preserve CRLF. OpenBSD's make and cc treat `\r` as a literal character, not whitespace, and choke.

**Fix.** Before any build on OpenBSD, recursive sweep:
```sh
find . \( -name '*.c' -o -name '*.h' -o -name '*.y' -o -name '*.l' -o -name 'Makefile' -o -name '*.mk' \) \
  -exec sh -c 'tr -d "\r" < "$1" > "$1.tmp" && mv "$1.tmp" "$1"' _ {} \;
```

**Prevention.** Add a `.gitattributes` with `* text=lf` on any repo crossed between Windows and OpenBSD. When scp'ing a directory, prefer `tar --to-stdout | ssh host 'tar -x'` over copying through Windows tools.

---

## 4. Anthropic rate limiting at ~10 tool uses

**Symptom.** Agent dispatched with a moderate prompt dies mid-investigation with a rate-limit error after ~10 tool calls. Output is partial. Sub-task is dropped on the floor.

**Root cause.** Concurrent agents share the account-level rate budget. Two or three running together can each hit the wall before completing useful work.

**Fix.** Per-agent prompts must include a tool-use budget (~25–30 calls) and explicit instructions to prioritise. When the parent is rate-pressured, dispatch one agent at a time, not in parallel. If an agent dies mid-task, re-dispatch with the partial state included.

**Prevention.** Top of every agent prompt: `## Budget. ~25 tool calls. If you'd exceed, stop and return what you have.` Avoid 4-way parallel dispatches unless tasks are small and read-only.

---

## 5. lambda2 chain-discount false positives

**Symptom.** The ranker surfaces functions like `iter_new`, `config_free_sa`, `comm_point_create_tcp` near the top. They look bug-shaped in the score but on read are obviously not.

**Root cause.** Algebraic connectivity (Fiedler value, lambda2) is low on any long sequential init/teardown chain. A pure linear CFG has lambda2 near zero. The signal is measuring "this is a chain" not "this is bug-shaped." Chains are common in init/destroy code that does N steps with no branching.

**Fix.** Manual triage filter: when scanning top-20, skip any function whose name or top-of-body shows init/free/teardown/setup/create patterns AND whose CFG is visibly linear. They are noise. Save the budget for branching parsers.

**Prevention.** Future ranker version should down-weight functions whose CFG is a near-linear path (degree-2 throughout). Until then, this is a known-noise class and the human catches it. Documented as a band that will not change with corpus size — it's structural in the metric.

---

## 6. Signal collapse on small N

**Symptom.** A signal validates beautifully on N=5 hand-curated positives (AUROC 0.70+, looks like a winner). Same signal on N=270 collapses to AUROC 0.51. Six weeks of "validated" framing evaporates.

**Root cause.** N=5 AUROC has a standard error so wide that any verdict is mostly noise. Pre-registration doesn't help when the positives were both inspiration and evaluation set.

**Fix.** Treat any AUROC claim at N < 30 positives as exploratory hypothesis-generation, not evidence. Build the bigger corpus first; design signals against it second. The Wave 10 pre-registered re-instatement bands (`if signal X crosses AUROC 0.55 with CI lower > 0.50 at N~276, walk-back was premature`) caught this exact failure mode cleanly.

**Prevention.** Hard rule: no signal is "validated" or "deprecated" until evaluated at N >= 30 positives with held-out CI. Below that, all results are provisional. See `findings/WAVE10_METHODOLOGY_CORRECTION.md` for the full vindication of this discipline.

---

## 7. Patch nitems() and signedness warnings (DHCPLEASED-001 lesson)

**Symptom.** Patch submitted to OpenBSD bugs list is rejected: "nitems undeclared" or "comparison of integers of different signs." Maintainer closes the report.

**Root cause.** `nitems()` is defined in `<sys/param.h>` on OpenBSD, not in `<sys/types.h>` or `<stdlib.h>`. If you include only the headers the original file uses and the file didn't pull `<sys/param.h>` already, your patch won't compile. Separately, `MINIMUM(a, b)` triggers `-Wsign-compare` if `a` is signed and `b` is unsigned (or vice versa) — common when one comes from a parsed wire length (`uint32_t`) and the other from a local index (`int`).

**Fix.** Use the explicit idiom `sizeof(arr) / sizeof((arr)[0])` instead of `nitems()` — works without any extra include. For signedness, cast at the comparison site with a comment: `(size_t)i < buf_len` and document why.

**Prevention.** Compile every patch with `-Wall -Wsign-compare` on the target OS before sending. Diff the warning count vs the unpatched baseline — if your patch adds even one warning, the maintainer will see it before they read the logic. Run the resulting binary against a semantic test (the same input that triggered the bug) to confirm the patch does what you claim.

---

## 8. bugs@ vs security@ confusion

**Symptom.** Live exploit details + working PoC sent to `bugs@openbsd.org`. Realisation 24h later that bugs@ is a public archived list. The exploit is now public before any fix exists.

**Root cause.** `bugs@openbsd.org` is the **public** bug-tracking list, archived at marc.info and openbsd.org/mail.html. `security@openbsd.org` is the **embargoed** address read by Theo and a small group, where pre-disclosure coordination happens.

**Fix.** If you've already sent to bugs@ in error: do not re-send. The cat is out. Email security@ to acknowledge and ask for guidance on what (if anything) to redact in a follow-up. Don't pretend it didn't happen.

**Prevention.** Before every disclosure send, look at the To: line and ask out loud: "is this list public or embargoed?" Bake the answer into a checklist at the top of every disclosure draft. Defense-in-depth notes that are not exploitable can go to bugs@. Working exploits go to security@.

---

## 9. AntiGrav-class fabrication (AI-assisted source review not verified upstream)

**Symptom.** Disclosure sent claiming OOB write in function X. Maintainer asks for the PoC and AFL output. There is no PoC; the AFL banner is from an unrelated harness; the function X doesn't have the structure the report describes; the patch references a constant that doesn't exist in the codebase. See `findings/OPENBGPD_community_ext_add_WITHDRAWAL.txt` for the worked example.

**Root cause.** AI-assisted source review produced plausible-looking analysis. The researcher did not open the current upstream source and read the actual function before sending. The model's training data was either older than the live code or hallucinated.

**Fix.** Withdraw immediately, in writing, with a full accounting of what was wrong and why. Do not try to salvage. Send the withdrawal to the same address(es) as the original. Apologise for the maintainer's time.

**Prevention.** Mandatory pre-send checklist:
- Open the current upstream file at the reported line. Read it.
- Confirm the function exists and has the structure claimed.
- Confirm any constants referenced in the patch exist in the codebase.
- Confirm any PoC files referenced actually exist on disk.
- Confirm any AFL/fuzzing evidence cited has the correct banner for the target.
- Run `prior_art_check` for the bug class against the file's history.

If any check fails, do not send. The disclosure pipeline's `hallucination_check` stage exists exactly for this.

---

## 10. Council collision (two LLMs returning identical text)

**Symptom.** Council review comes back with two reviewers (e.g. ChatGPT and Gemini) producing word-for-word identical paragraphs. Looks like a structural problem with the methodology.

**Root cause.** Paste accident. The reviewer's response was copy-pasted from another reviewer's window during the manual Council collation, or the same prompt was accidentally sent to one model twice and the second response logged as the wrong reviewer.

**Fix.** Re-run the affected reviewer in a fresh session with the original prompt. Do not try to reconcile the duplicated text — discard it and start clean. Log the collision so it's clear in the audit trail.

**Prevention.** When collating Council responses, paste each into a separately-named file before doing any cross-reading. Don't multi-paste from a single clipboard buffer across reviewers in the same session.

---

## 11. Surface-pattern signal without caller-bounds = AntiGrav failure mode

**Symptom.** `rmt_null_test` (or any structural ranker) surfaces a function that contains plausible-looking `size_t` arithmetic — integer overflow before a bounds check, underflow before a `memcpy`/`memmove`, widening cast on a wire-derived length. A disclosure is drafted on the basis of the local arithmetic alone. On read-back the caller turns out to bound the input (DNS wire format ≤255, config-validated whitelist, sockaddr_storage-sized destination, etc.) or a post-subtraction range check catches the wrapped value. The "bug" is not a bug; sending would have burned signal credibility with the maintainer.

**Root cause.** Structural recall is not caller-level precision. `rmt_null_test` (and any similar pattern-surface metric) is a *recall* tool — it finds shapes worth a human read. It does NOT enumerate call sites, does NOT propagate per-caller upper bounds, does NOT reason about post-checks that catch a wrapped value before it reaches the dangerous sink. Treating a surface match as a finding skips the precision step that turns a candidate into a disclosure.

**Fix.** Mandatory **caller-bounds gate** in `disclosure_template.py`, with surfacing helper `penfold/disclose/caller_bounds_detector.py` (regex sweep over the source tree, JSON output; not a solver — recall-prioritised surfacing aid for the human filling the gate). The gate adds a `CALLER-BOUNDS ANALYSIS` field with four sub-fields (call sites enumerated, per-call upper bound, post-subtraction check if any, verdict) and refuses to emit the disclosure unless the verdict is `TRULY-UNBOUNDED`. The other three verdicts (`BOUNDED-BY-CALLER`, `BOUNDED-BY-POSTCHECK`, `DESIGN-INVARIANT`) close the candidate as FP. The helper auto-flags common bounded constants: ≤255 for DNS names, ≤16 for IPv6 octet writes, ≤`sizeof(sockaddr_storage)` for socket-address copies.

**Prevention.** Gate auto-runs on any disclosure draft whose patch context contains `size_t` arithmetic, `memcpy`/`memmove`/`bcopy` with a computed length, or a widening integer cast. A `--legacy-skip-gate` flag exists for grandfathered drafts but every use is logged and reviewed. Worked example that motivated the gate: the three unbound rmt_null_test candidates of 2026-05-25 (`az_nsec_wildcard_denial`, `addr_to_nat64`, `synth_dname_msg`) — all three failed the caller-bounds analysis (zone-parsed ≤255, config-validated whitelist, post-subtraction `> LDNS_MAX_DOMAINLEN` check respectively), 3/3 correctly rejected before any disclosure went out. See `findings/HUNT_UNBOUND_PRIORART_CHECK.md`.

---

## 12. Joern CPG builds take 5–15 min per daemon

**Symptom.** Agent dispatched to "screen all OpenBSD daemons" hits its tool budget while still on the second CPG build. Returns with one daemon screened and no useful output.

**Root cause.** CPG construction is not cheap. A medium daemon (eigrpd, ospfd) is 5–8 min; a large one (smtpd, bgpd) is 12–15 min. An agent with a 25-tool budget that needs to build 8 CPGs will die at the third.

**Fix.** Build CPGs in advance from the owning session with `run_in_background: true`, one per daemon, cached on disk. Then dispatch agents to query the pre-built CPGs, never to build them. If a build truly must happen mid-task, delegate it to a long bash bg from the parent session (see failure-mode #2) and have the agent poll the output file's existence.

**Prevention.** Maintain a CPG cache directory (`cpg_cache/<daemon>-<src-hash>.cpg`) keyed by source hash. Agents check the cache first and only request a build (back to the parent) if it's missing. Document expected build times in the per-daemon README so dispatchers can budget accordingly.

---
