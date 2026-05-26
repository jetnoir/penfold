# Example 2 — rpki-client hunt

Hunt date: 2026-05-25. Target: OpenBSD `rpki-client`. Tool:
`penfold.recon.hunt_rmt_null` against the same Wave-10 corpus as Example 1.

## What the ranker did

The rpki-client subset of the top-30 yielded one candidate that survived
the boilerplate filter:

- Candidate 14: `mft_buffer` in `mft.c` — a serialiser that walks
  `for (i = 0; i < p->filesz; i++) io_str_buffer(..., p->files[i].file, ...)`.
  If `p->filesz` is desynced from the actual length of `p->files[]`, the
  loop performs an OOB read.

The shape is real: there is no in-function check that `filesz` matches
the allocated length of `files[]`. A caller bug that increments `filesz`
without growing `files[]`, or that decrements the array without
decrementing `filesz`, walks the loop off the end.

## The cross-function invariant lesson

This is the case-study that motivated the cross-function-invariant gate
in the disclosure pipeline.

The candidate looks like an OOB read in isolation. The "fix" looks
obvious: add a bound check inside the loop. Both the disclosure draft and
the patch suggestion came out cleanly from the first pass.

The prior-art check then surfaced a 2023 commit by the rpki-client
maintainer that *removed* a similar check from a sibling function, with
the commit message "filesz and files[] are always kept in sync at the
allocation site; checking again here was redundant." The invariant the
ranker had treated as missing was actually maintained by construction —
specifically, every producer of a `struct mft` allocates `files[]` and
sets `filesz` in the same critical section.

Closing this candidate as FP required reading three call sites and
confirming the invariant. The caller-bounds gate doesn't catch this on
its own — `filesz` is a `size_t` field set elsewhere, not a function
argument. What catches it is reading the invariant the producers
maintain, which is a discipline the disclosure-template gate enforces by
asking explicitly "what invariant, if any, makes this safe?"

## Lesson

OOB-shaped code is not always an OOB bug. Sometimes the invariant lives
in the allocator, not in the consumer. The cross-function-invariant gate
turns this from a hidden assumption into an explicit field in the
disclosure draft. If the field is empty, the disclosure does not emit.

The rpki-client `mft_buffer` candidate is exactly the kind of finding
that would have shipped as a disclosure under a less disciplined
pipeline, and exactly the kind of false-positive that erodes vendor trust
once it ships. Closing it cost twenty minutes of reading. Worth it.
