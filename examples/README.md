# examples/

Case studies from the campaign that produced penfold. Each one walks a
hunt from corpus to verdict: rank, audit, prior-art check, decide.

The pattern across all four examples is the same: `rmt_null_test` surfaces
a top-30 candidate list, most are false positives in obvious ways
(boilerplate, struct init, daemon entry), a small number look genuinely
suspicious, and the caller-bounds gate plus prior-art check resolves each
one. The examples are useful because they show the gates working — most of
penfold's value is in the candidates it *closes*, not the ones it ships.

- `01_unbound_hunt.md` — three plausible candidates in OpenBSD's vendored
  unbound; all three closed by caller-bounds / prior-art.
- `02_rpki_client_hunt.md` — rpki-client top-30; the cross-function
  invariant lesson on candidate 14.
- `03_ntpd_hunt.md` — ntpd top-30; the 7th absorption mechanism
  (state-machine flag clear) worked example on `handle_auto_reachability`.
- `04_wireguard_hunt.md` — WireGuard kernel-side negative control hunt.
