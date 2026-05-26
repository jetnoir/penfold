# Mk II Pipeline — OPERATIONS

**End-to-end run book** for the corrected post-Wave-10 pipeline.

This document supersedes any earlier instructions that named `bayes_fuse v2` or `cg_dist_score` as the primary ranking signal. As of 2026-05-25, the production primary ranker is `rmt_null_test` standalone, run via the fast batch driver `_wave9_obsd/hunt_rmt_null_v2.py`.

Cross-references:
- `findings/WAVE10_METHODOLOGY_CORRECTION.md` — why the ranker stack changed
- `findings/HUNT_RMT_NULL_TOP30_TRIAGE.md` — worked example, hunt 2026-05-25
- `docs/HOW_WE_GOT_HERE.md` — pipeline state
- `README.md` — verify→disclose toolchain reference

---

## 0. Conventions

- **Source root (OpenBSD VM):** `user@host:/path/to/openbsd-src` (madHatter)
- **Binary root (OpenBSD VM):** `root@<asan-vm>:/usr/sbin` (stock 7.8 amd64) and `/tmp/mh_bin` (custom builds)
- **Lab VMs:** Debian fuzz host <openbsd-vm>; Pi 400 <pi400>; Vaio <vaio>; arm64 qemu on Pi
- **Windows host workspace:** `<workspace>\`
- **Vendor reply log:** `memory/vendor_reply_log.md`

All examples use real paths from the live campaign.

---

## 1. Pre-flight

### 1.1 Pick a corpus

The Wave 10 reference corpus is at:

```
~/mkii_wave5/bigger_corpus_v2.pkl       # N=11,415 CFGs, 270 labelled positives
~/mkii_wave5/wave10_labels.json         # the 270-positive label file
```

For a fresh hunt against a new daemon, generate CFGs with the build agent's standard CFG extractor and place the pickle alongside the reference corpus so the same scorer scripts can ingest it.

### 1.2 Activate the venv

On the Vaio (preferred — 86% of Dell-VM throughput, lower latency for interactive triage):

```bash
ssh user@host
source ~/mkii_wave5/venv/bin/activate
cd ~/mkii_wave5
python3 -c "import networkx, numpy, scipy; print('OK')"
```

On the Windows host (for hallucination_check / disclosure_template / prior_art_check):

```powershell
cd <workspace>\tools
# stdlib-only; no venv needed for the disclosure-side tools
python --version   # 3.12+
```

### 1.3 Confirm scorer versions

```bash
ls -la _wave9_obsd/hunt_rmt_null_v2.py    # the fast batch driver
ls -la penfold/recon/rmt_null_test.py    # the per-function library
md5sum _wave9_obsd/hunt_rmt_null_v2.py    # paste into ops log
```

---

## 2. Score a fresh corpus

The fast scorer is `_wave9_obsd/hunt_rmt_null_v2.py`. It calls `rmt_null_test.lambda2_normalised` per CFG with a size-stratified empirical null (percentile within bins of similar `n`) rather than per-function Monte Carlo. Equivalent statistical shape, ~100× faster, arguably a better null because it uses the actual CFG distribution.

```bash
ssh user@host 'cd ~/mkii_wave5 && \
    python3 _wave9_obsd/hunt_rmt_null_v2.py \
        --corpus bigger_corpus_v2.pkl \
        --output _wave9_obsd/hunt_rmt_null_scores.json \
        --exclude-n-below 10 --exclude-n-above 300 --exclude-lambda2-zero'
```

Runtime: ~17 s on the Vaio for N=11,415.

Output schema (NDJSON):

```
{"function": "smtpd/lka.c::lka", "n": 28, "m": 47, "lambda2": 0.0091, "pct": 0.12}
```

**Lower `pct` = more bottlenecked = more bug-shaped.** Top-of-list is most interesting.

**Do NOT** also run `bayes_fuse`, `cg_dist_score`, `dom_score`, `rmt_score_nb`, `tda_score`, or `fanin_features` as standalone rankers. They are deprecated or walked back. `cg_dist_score` may still be useful as a secondary tiebreaker on the rmt_null_test top-N, but is NOT a primary signal.

### 2.1 Sanity check before triage

```bash
python3 -c "
import json
with open('_wave9_obsd/hunt_rmt_null_scores.json') as f:
    rows = [json.loads(l) for l in f]
labels = json.load(open('wave10_labels.json'))
positives = set(labels['positives'])
top50 = [r['function'] for r in sorted(rows, key=lambda r: r['pct'])[:50]]
print(f'positives in top-50: {sum(1 for f in top50 if f in positives)}/270')
"
```

Expected: **3/270 in top-50, 10/270 in top-200, 38/270 in top-1000** for the reference corpus. If you don't see roughly this, the scorer broke — investigate before triaging.

---

## 3. Triage top-N

### 3.1 Read the score file

Sort by `pct` ascending. The first 30 are the working set; for new corpora 50 is fine.

### 3.2 Exclude known-bug list

From `memory/project_openbsd_findings.md`, exclude:

```
eigrp_applymask, lsa_check, ax_pdutoostring, in6_prefixlen2mask,
rt_calc, applymask*, m_get_sockaddr
```

Plus structural noise patterns from the corpus:

```
_RB_*, _TAILQ_*, *_cmp*
```

These show up at the top because RB/TAILQ macros expand into bottlenecked CFGs — not real bugs.

### 3.3 Per-candidate verdict notes

Open each candidate in the source tree (`~/openbsd-src/...`) and write a one-line verdict in a markdown table:

| Verdict | Meaning | Action |
|---|---|---|
| `FP` | False positive — code is fine | Move on |
| `FP-test` | Test harness, not in shipped binary | Move on |
| `FP-daemon-loop` | Main event loop, large CFG by design | Move on |
| `PLAUSIBLE` | Real candidate, needs source audit | Open file, write findings note |
| `PLAUSIBLE-config` | Real bug shape but currently guarded by config validation | Hardening note candidate |
| `POS (known)` | Already-disclosed positive that should have been excluded | Update exclusion list |

Worked examples from hunt 2026-05-25 (`findings/HUNT_RMT_NULL_TOP30_TRIAGE.md`):

- `unbound/services/authzone.c::az_nsec_wildcard_denial` — `if (cenmlen+2 > sizeof(wc))` integer-overflow check; if `cenmlen == SIZE_MAX-1`, sum wraps to 1, bypass passes, `memmove` blows 255-byte stack buffer. **PLAUSIBLE** — needs proof attacker can drive `cenmlen` via auth-zone parsing.
- `unbound/services/cache/dns.c::synth_dname_msg` — `newlen = q->qname_len + dtarglen - rrset->rk.dname_len` is `size_t`; underflows on malformed cached DNAME. **PLAUSIBLE** — same shape as classic dname-length CVEs.

Save the triage table as `findings/HUNT_<TARGET>_<DATE>_TRIAGE.md`.

---

## 4. Prior-art check (the AntiGrav-failure-mode prevention step)

Before drafting a disclosure, confirm the bug isn't already public. Three lookups:

### 4.1 Upstream git log

For projects vendored into OpenBSD (unbound, libressl, ldns, etc.), check the upstream repo, not the OpenBSD tree — OpenBSD's vendored version may lag by months.

```bash
# unbound example
git clone --depth 200 https://github.com/NLnetLabs/unbound /tmp/unbound-upstream
cd /tmp/unbound-upstream
git log --all --oneline -- services/cache/dns.c | head -20
git log -S 'synth_dname_msg' --all --oneline
```

If you see a recent commit touching the suspect line, read it. If it's a fix for the bug you found, **stop** — file a backport request to bugs@ instead of a vulnerability disclosure.

### 4.2 CVE search

```bash
python3 penfold/disclose/prior_art_check.py \
    --keyword 'unbound DNAME' \
    --keyword 'unbound dname underflow' \
    --years 2024-2026
```

Returns NVD hits + a "no obvious duplicate" verdict, or a list of overlapping CVEs to read first.

### 4.3 OpenBSD vendored-version lag check

```bash
ssh user@host \
    'grep -r "unbound .*[0-9]\.[0-9]" /home/<user>/openbsd-src/usr.sbin/unbound/configure.ac'
# Compare to upstream NEWS / Changelog
```

If OpenBSD ships unbound 1.18 and upstream is on 1.21 with the fix in 1.20, the bug is already public — backport request, not disclosure.

This is the AntiGrav failure mode: filing a "novel" disclosure for a bug fixed upstream 18 months ago. Always do this step.

---

## 4.5 Caller-bounds gate (mandatory, post-prior-art, pre-hallucination-check)

**Why this step exists.** Prior-art-check confirms the bug isn't already public. Hallucination-check confirms the draft's factual claims match ground truth. Neither answers the question: *can the caller actually reach the bad arithmetic with a value that violates the local check?* That question is the dividing line between a `rmt_null_test` surface hit (recall) and a real candidate (precision). Skipping it is the second AntiGrav failure mode — sending a "bug" that no caller can drive.

**When the gate fires.** `disclosure_template.py` auto-runs the gate when the draft's patch context contains:
- `size_t` arithmetic (especially `+`, `-`, `*` on size_t operands)
- `memcpy` / `memmove` / `bcopy` with a computed length argument
- A widening integer cast (e.g. `(size_t)int_var`)

**What the gate requires.** A new `CALLER-BOUNDS ANALYSIS` field with four sub-fields:

1. **Call sites.** Every caller of the target function, enumerated. Use the helper:
   ```bash
   python3 penfold/disclose/caller_bounds_detector.py \
       --func az_nsec_wildcard_denial \
       --source /home/<user>/mkii_wave5/openbsd-src \
       --output /tmp/cb_az_nsec.json
   ```
   The helper is a surfacing aid, not a solver — it enumerates call sites, length-shaped arguments, and visible `if (X > CONST)` / `X = MIN(X, CONST)` post-checks/clamps via regex sweep. Output is JSON. The human reads it and decides the verdict. Known-small-bound macros auto-recognised: `LDNS_MAX_DOMAINLEN`/`MAXDNAME` (255), `IFNAMSIZ`/`IF_NAMESIZE`/`INET_ADDRSTRLEN` (16), `INET6_ADDRSTRLEN` (46), `MAXHOSTNAMELEN` (256), `NS_MAXDNAME` (1025).
2. **Per-call upper bound.** For each call site, the demonstrated upper bound on the argument that drives the suspect arithmetic. "Unknown" is not acceptable — trace it or mark the verdict TRULY-UNBOUNDED.
3. **Post-check.** Any range check on the result that catches the wrapped/overflowed value before it reaches the sink. (Underflowed `size_t` is near SIZE_MAX, which trivially fails a `> LDNS_MAX_DOMAINLEN` test.)
4. **Verdict.** One of:
   - `TRULY-UNBOUNDED` — proceed with disclosure
   - `BOUNDED-BY-CALLER` — close as FP, file a hardening note only if part of a class
   - `BOUNDED-BY-POSTCHECK` — close as FP, optional code-quality note
   - `DESIGN-INVARIANT` — close as FP, document the invariant if undocumented

The helper auto-flags common bounded constants: ≤255 for DNS names, ≤16 for IPv6 octet writes, ≤`sizeof(sockaddr_storage)` for socket-address copies.

**Grandfather flag.** `--legacy-skip-gate` exists for drafts predating the gate. Every use is logged. Don't use it for new drafts.

**Worked example (3/3 caught).** The unbound rmt_null_test hunt of 2026-05-25 surfaced three size_t-arithmetic candidates. All three failed the gate:

| Function | Argument | Per-call upper bound | Post-check | Verdict |
|---|---|---|---|---|
| `az_nsec_wildcard_denial` | `cenmlen` | ≤255 (DNS wire format, zone-parsed) | — | `BOUNDED-BY-CALLER` |
| `addr_to_nat64` | `nat64_prefixnet` | {32,40,48,56,64,96} (config-validated) | — | `BOUNDED-BY-CALLER` |
| `synth_dname_msg` | `newlen` | unbounded after subtract | `> LDNS_MAX_DOMAINLEN` catches huge size_t | `BOUNDED-BY-POSTCHECK` |

None sent. Full analysis in `findings/HUNT_UNBOUND_PRIORART_CHECK.md`.

---

## 5. Compile-test a patch

**Mandatory.** From the patch-discipline memory: DHCPLEASED-001 was rejected because the submitted patch used `nitems()` without `<sys/param.h>` and tripped `-Wsign-compare`. Never submit a patch you haven't built on madHatter.

### 5.1 SSH to madHatter

```bash
ssh root@<asan-vm>
# password: 24M0nst3r94
cd /home/<user>/openbsd-src
```

### 5.2 Apply patch + build with full warning suite

```bash
cd usr.sbin/<daemon>
patch -p0 < /tmp/MYBUG-001.diff
make clean
make CFLAGS='-Wall -Wextra -Wsign-compare -Wshadow -Wcast-align -Werror' 2>&1 | tee /tmp/build.log
```

Compare warning count to unpatched:

```bash
grep -c 'warning:' /tmp/build.log
# Should be: same as unpatched. New warnings = patch defect.
```

### 5.3 Semantic runtime test

For smtpd, use the `-n` config-syntax check as a smoke test:

```bash
make install
/usr/sbin/smtpd -n -f /etc/mail/smtpd.conf
echo $?    # 0 = config still parses
```

For other daemons, the agent's `harness_gen.py` output + a minimal protocol exchange.

### 5.4 OpenBSD-specific gotchas

- `nitems()` needs `<sys/param.h>` — or use `sizeof(arr)/sizeof(arr[0])` directly
- `MINIMUM()` warns on mixed signedness — cast explicitly
- `bugs@` is **public**, `security@` is **embargoed** — see §7
- Do NOT use `__attribute__((unused))` on parameters; OpenBSD style is the `(void)param;` cast

---

## 6. Hallucination check

Run `hallucination_check.py` on the draft disclosure **before** sending — and **after** the caller-bounds gate in §4.5 has returned `TRULY-UNBOUNDED`. The order matters: hallucination-check verifies cosmetic claims (file paths, line numbers, function names) against ground truth, but it does NOT reason about caller-side reachability. A draft that's caller-bounded but cosmetically clean will pass hallucination-check and still be wrong.

Hallucination-check catches the cosmetic-drift category that has caused real rejections.

```bash
python3 penfold/disclose/hallucination_check.py \
    findings/MYBUG-001_disclosure_email.txt \
    --source-root user@host:/path/to/openbsd-src \
    --binary-root root@<asan-vm>:/usr/sbin \
    --report findings/MYBUG-001_hcheck.md
```

Exit codes:
- `0` = CLEAN — safe to send
- `1` = DRIFT — fix line numbers / file paths, re-run
- `2` = WRONG — disclosure has a factual error; do not send

Real-campaign example: EIGRPD-001 draft flagged "util.c v1.12 (2022/12/28)" as ambiguous between 4 different `util.c` files. Fix: prefix all `util.c` mentions with `usr.sbin/eigrpd/`. Re-ran, CLEAN.

---

## 7. Choose bugs@ vs security@

| Recipient | When to use | Embargo? |
|---|---|---|
| `bugs@openbsd.org` | Source-confirmed defects, hardening-class notes, DoS-only, anything live-negative on shipped binary, anything where the daemon already loses on input you control | **Public archive** |
| `security@openbsd.org` | Live pre-auth RCE on a shipped service, kernel memory-disclosure, anything where embargo materially helps users | Embargoed |

**Default to `bugs@`.** OpenBSD's philosophy treats most memory-safety defects as defects, not secrets. Use `security@` only when you have a live, exploitable, pre-auth issue on a service that ships enabled by default.

Worked precedent from the live campaign:

- OSPF6D-001, SNMPD-001, SLAACD-001, DHCP6LEASED-001 — `bugs@` (source-confirmed, live-negative, hardening-class)
- EIGRPD-001 — `bugs@` (pre-auth single-packet DoS, but no RCE primitive — adjacent network, DoS-only)
- OpenSMTPD m_get_sockaddr — `bugs@` (defensive hardening; nothing exploitable on shipped binary)

No bug in this campaign so far has warranted `security@`. That's normal — most defects don't.

---

## 8. Send

### 8.1 Compose

Generate the skeleton via `disclosure_template.py`:

```bash
python3 penfold/disclose/disclosure_template.py \
    --bug-id UNBOUND-001 \
    --vendor openbsd \
    --target unbound \
    --short-title "DNAME synth_dname_msg size_t underflow on malformed cached DNAME" \
    --severity medium \
    --auth post-cache-poison \
    --output findings/UNBOUND-001_disclosure_email.txt
```

Fill the 8 TODO blocks. Re-run hallucination_check after every substantive edit.

### 8.2 Sleep on it

**Always wait 24 h before send.** Fresh-eyes re-read on a different day catches things hallucination_check can't (tone, framing, missing context, ambiguous claims).

### 8.3 Send

Two options:

- **neomutt on the Vaio**, with the message in `~/Maildir/drafts/` — preferred for OpenBSD destinations because the plain-text body survives unmolested.
- **Paste-to-Gmail web** — fallback for Apple disclosures (Apple's intake portal requires HTML form fields anyway).

cc decisions:
- `bugs@openbsd.org` for OpenBSD bug reports — never cc, never bcc, never CC the relevant developer (Claudio Jeker etc.) — they read the list.
- `product-security@apple.com` for Apple — single recipient.
- For multi-vendor (e.g. an upstream vendored project), cc upstream maintainer; don't expect a reply, do expect them to pick it up from the OpenBSD ML.

---

## 9. Track

### 9.1 Update vendor_reply_log

```
edit <workspace>\memory\vendor_reply_log.md
```

Add a row:

```markdown
| 2026-MM-DD | UNBOUND-001 | bugs@openbsd.org | sent | awaiting reply | findings/UNBOUND-001_disclosure_email.txt |
```

Update the row when the vendor replies, when a fix lands, and when a CVE is assigned.

### 9.2 MITRE CVE filing

When the fix lands publicly (commit visible on `cvs.openbsd.org` or `github.com/openbsd`), file a CVE via the MITRE form:

- https://cveform.mitre.org/
- Choose "Request a CVE ID"
- Reference the public commit URL — without that they reject as embargoed
- Note your researcher email (NOT the disclosure email)
- Expect 1–4 weeks for assignment

For Apple, CVE is auto-assigned in the Fall/Spring advisory and shows up in the security note at https://support.apple.com/en-gb/HT201222 — no MITRE filing needed.

### 9.3 Publish

After CVE assignment (or 90 days post-disclosure if no reply), write the blog post for `stuart-thomas.com/are-you-there/`. Use the voice brief at `memory/stuart_thomas_voice_brief.md`.

---

## Appendix A — Quick reference: the hunt loop

```
0. ssh user@host; cd ~/mkii_wave5; source venv/bin/activate
1. python3 _wave9_obsd/hunt_rmt_null_v2.py --corpus bigger_corpus_v2.pkl \
       --output _wave9_obsd/hunt_rmt_null_scores.json
2. (sanity check 3/270 top-50)
3. Sort by pct ascending; take top 30; exclude known-bug list + RB/TAILQ noise
4. Per candidate: open in $EDITOR, write FP/PLAUSIBLE verdict
5. For each PLAUSIBLE: prior_art_check + upstream git log
6. Survivors: draft patch; compile-test on madHatter
7. Draft disclosure via disclosure_template.py
8. hallucination_check.py (exit 0 required)
9. Sleep 24 h
10. Send bugs@openbsd.org (default) or security@ (live RCE only)
11. Update vendor_reply_log.md
12. When fix lands: file MITRE CVE
13. After CVE: blog post on /are-you-there/
```

---

## Appendix B — Tool status at a glance (Wave 10, 2026-05-25)

| Tool | Status | Use? |
|---|---|---|
| `rmt_null_test` (`hunt_rmt_null_v2.py`) | PRIMARY | **Yes — primary ranker** |
| `cg_dist_score` (`call_graph_features.py`) | SECONDARY | Tiebreaker on top-N only |
| `refactor_regression` | NICHE | Only for regression-class bugs |
| `cpg_ranker` | UNAFFECTED | Yes — orthogonal pattern-query |
| `bayes_fuse` v1/v2/v3 | DROPPED | No |
| `rmt_score_nb`, `dom_score`, `tda_score`, `fanin_features` | DEPRECATED | No |
| `frame_check`, `fingerprint_locate` | UNAFFECTED | Yes — verify phase |
| `harness_gen`, `bsd_pwn` | UNAFFECTED | Yes |
| `disclosure_template`, `hallucination_check`, `prior_art_check` | UNAFFECTED | Yes |
| `mkii_run` (orchestrator) | UNAFFECTED | Yes — pass through |

For per-tool detail, see the README beside each tool. For the methodology story behind the ranker changes, see `findings/WAVE10_METHODOLOGY_CORRECTION.md`.
