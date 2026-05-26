# Example 4 — WireGuard kernel hunt

Hunt date: 2026-05-25 (Wave 11). Target: OpenBSD `sys/net/if_wg.c` — the
in-kernel WireGuard implementation. Tool: `penfold.recon.hunt_rmt_null` on
a kernel-side corpus.

## What the ranker did

This was the campaign's first kernel-side hunt. The corpus was built by
running `penfold.recon.libclang_extractor` against `sys/net/if_wg.c` and
its dependencies. Top-30 ranked, audited, all classified as either
boilerplate (the WireGuard crypto wrappers consist mostly of mechanical
TLV serialisation) or design-bounded (the protocol's fixed-size message
shapes constrain most length-shaped arguments at compile time).

Zero candidates survived the audit pass.

## Why the negative control matters

WireGuard is a hard target. The protocol is small, the parser is short,
the kernel implementation is the reference for what tight modern network
code looks like in C. If the ranker had produced a long list of
high-confidence candidates on WireGuard, that would have been evidence
the ranker was over-flagging on tight code — false positives from low
lambda_2 driven by boilerplate similarity rather than bug-shape.

The ranker produced no candidates that survived audit. That is the
expected behaviour on tight code and constitutes a negative control: the
ranker is not just flagging "any function the analyst hasn't seen
before."

## Lesson

A hunt that finds nothing is still a hunt. Negative-control hunts on
known-tight code (WireGuard, ChaCha20-Poly1305 implementations, BoringSSL
core paths) are how you build confidence that the ranker's positive
findings on other targets are signal rather than noise.

If a future revision of `rmt_null_test` started flagging WireGuard
candidates that didn't survive audit, that would be the canary that the
ranker had regressed. Keep the WireGuard hunt in the regression suite.

WireGuard hunt outcome: zero candidates, one negative-control datapoint
in the ranker's calibration record.
