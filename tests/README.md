# tests/

Tests are the next thing to add.

The 0.1.0 extraction prioritised getting the load-bearing tools into a
clean, importable layout. Each tool was validated during the original
research campaign against real OpenBSD source and binaries, but those
validations were ad-hoc shell sessions, not pytest fixtures.

To-do, roughly in priority order:

1. `tests/recon/test_rmt_null_test.py` — port the existing
   `tools/01_recon/test_rmt_null_test.py` over and confirm it still passes.
2. `tests/verify/test_frame_check.py` — golden-file tests against the five
   known-good frame layouts (OSPF6D-003 amd64 sites, LDPD-001, EIGRPD-001,
   plus arm64 OSPF6D-003).
3. `tests/disclose/test_caller_bounds_detector.py` — backtest fixtures from
   `findings/HUNT_CALLER_BOUNDS_BACKTEST.md`.
4. CI: GitHub Actions or sourcehut builds.

Until then: each module has a `__main__` you can run by hand, and the
docstrings carry the CLI invocations we know work.
