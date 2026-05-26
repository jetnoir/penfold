# Example 1 — Unbound hunt

Hunt date: 2026-05-25. Target: OpenBSD's vendored copy of NLnetLabs unbound
1.24.2. Tool: `penfold.recon.hunt_rmt_null` against a libclang-extracted
corpus of 11,415 functions.

## What the ranker did

`hunt_rmt_null` scored 8,216 functions (excluded n<10, n>300, lambda_2=0)
in 17 seconds on a workstation. Top-30 sanity: positives in top-50 = 3 of
270 labelled positives, top-200 = 10, top-1000 = 38 — consistent with the
held-out AUROC of 0.62.

The audit pass excluded boilerplate (red-black tree macros, comparators,
test harnesses) and known prior positives. The unbound subset of the
top-30 produced three candidates that looked genuinely suspicious:

1. `az_nsec_wildcard_denial` in `services/authzone.c` — integer-overflow
   bypass of an `if (cenmlen+2 > sizeof(wc))` check, leading to a 255-byte
   stack `memmove` overrun into `wc[LDNS_MAX_DOMAINLEN]`.
2. `addr_to_nat64` in `util/net_help.c` — increment loop writing into a
   16-byte `s6_addr` with only `log_assert` (compiled out in release) as
   the upper bound.
3. `synth_dname_msg` in `services/cache/dns.c` — `size_t` subtraction
   `q->qname_len + dtarglen - rrset->rk.dname_len` that underflows if the
   cached DNAME length exceeds the query name length.

All three are mechanically real defects in source. All three would have
been disclosure candidates under the AntiGrav-era pipeline. None of the
three survives the prior-art and caller-bounds gates.

## What the gates did

**Candidate 1 — `az_nsec_wildcard_denial`.** The only caller passes
`ce->namelen` where `ce` is `struct auth_data*`. Those nodes are created
exclusively from parsed zone-file wire data via `sldns_fp2wire_rr_buf()`,
and DNS wire format enforces a 255-byte name-length limit at parse time.
`cenmlen` cannot approach `SIZE_MAX`. Caller-bounds verdict:
`BOUNDED-BY-CALLER`. Closed as FP.

**Candidate 2 — `addr_to_nat64`.** The upper bound on `nat64_prefixnet`
lives in config validation, not in the function itself. A future caller
that bypassed config validation would walk the loop OOB. Today's callers
all flow through config validation. Caller-bounds verdict:
`DESIGN-INVARIANT`. Closed as a hardening note rather than a disclosure
(the design invariant should be enforced at the function boundary, not
upstream).

**Candidate 3 — `synth_dname_msg`.** Prior art: NLnet Labs advisory 2023
already addressed the underflow in this code path. The fix landed in
1.18.0; OpenBSD's vendored 1.24.2 includes the fix. The source pattern
the ranker spotted is the *post-fix* code, which still looks shaped like
the bug but now has the missing precondition. Closed as FP via prior-art.

## Lesson

The ranker did its job: it surfaced three genuinely-suspicious functions
out of 8,216. The gates did their job: caller-bounds closed two, prior-art
closed one. The net output for this hunt is zero disclosures and one
hardening note recommendation (`addr_to_nat64` should enforce the bound
internally). That is a successful hunt.

The AntiGrav-era walk-back failures specifically came from skipping the
prior-art step. Don't skip it.
