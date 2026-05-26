# Example 3 — ntpd hunt

Hunt date: 2026-05-25 (Wave 11). Target: OpenBSD `ntpd`. Tool:
`penfold.recon.hunt_rmt_null` against the Wave-10 corpus.

## What the ranker did

ntpd produced a single high-confidence candidate in the top-30:
`handle_auto_reachability` in `client.c`. The source defect is real and
unambiguous: a path through the function dereferences a peer pointer that
the calling context has already freed, on a specific sequence of
reachability-bit transitions.

In isolation the function reads as a use-after-free with attacker-influenced
timing (the reachability bits are driven by whether expected NTP replies
arrive within the polling window). The harness verifies the UAF cleanly
under ASAN.

## The 7th absorption mechanism

`handle_auto_reachability` is the worked example for the 7th absorption
mechanism added to the Paper 5 catalogue: state-machine clear of gating
flag.

The defect lives behind a state-machine flag (`peer->auto_reachable`) that
the daemon clears in the same code path that would otherwise reach the
free. The clear runs unconditionally before the use, so the use never
happens with a valid stale pointer:

```c
// In the path that would otherwise UAF:
peer->auto_reachable = 0;       // gate clear
client_query(peer);             // also frees on certain returns
if (peer->auto_reachable)       // gate is now closed
    handle_auto_reachability(peer);  // never runs after the free
```

The harness misses this because the harness calls
`handle_auto_reachability` directly, bypassing the state-machine. The
shipped daemon never reaches the function in the post-free state because
the state-machine clear is unconditional on the path that would do the
free.

`frame_check` is the wrong tool here — there's no frame defect to verify.
What catches it is reading the state-machine, not just the function. The
disclosure pipeline added a "state-machine reachability" field to the
template as a result.

## Lesson

Source-confirmed defect plus harness-positive ASAN does not equal live
exploit. The state-machine gate is one of seven mechanisms that turn an
apparent defect into a non-exploitable outcome on the shipped binary. The
discipline of always reading the call sites and the state-machine before
disclosing is what catches mechanism 7.

ntpd hunt outcome: zero disclosures, one entry added to the absorption
catalogue, one new field added to the disclosure template. The hunt was
methodology-positive even though it produced no shipped bug.
