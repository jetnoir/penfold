# Changelog

All notable changes to penfold are recorded here.

## 0.1.2 — 2026-05-26 — license reverted, pre-publish cleanup

License reverted from MIT back to **BSD-2-Clause** to keep the package
consistent with the published methodology paper
*The Calculator Discipline* ([doi:10.5281/zenodo.20393083](https://doi.org/10.5281/zenodo.20393083)),
which references the tool as BSD-2-Clause in §6 and §8. The two licences are
functionally near-identical for permissive use; the choice here is paper-record
integrity, not a functional change.

Other pre-publish cleanups in this release:

- Acknowledgements section added to `README.md` (OpenBSD maintainers in their
  public capacity, companion methodology papers with DOIs, third-party
  library credits).
- `pyproject.toml` `Source` URL pointed at `github.com/jetnoir/penfold`;
  Documentation and methodology-paper URLs added under `[project.urls]`.
- `SECURITY.md` contact updated from `stuart@` to `security@triageforge.co.uk`
  (matches the role-based address declared on the TriageForge security policy).
- Lab-specific example invocations in `penfold/disclose/hallucination_check.py`
  replaced with `user@host:/path/...` placeholders.
- `docs/REFERENCES.md` cross-references cleaned of author-workstation paths.

## 0.1.1 — 2026-05-26 — license change (later reverted)

License changed from BSD-2-Clause to MIT. Reverted in 0.1.2 — see above.

## 0.1.0 — 2026-05-26 — initial extraction from research campaign

First public extraction, pulled from a 13-day OpenBSD vulnerability-research
campaign (May 2026). Tools that were validated as load-bearing during the
campaign were copied verbatim; tools that were tried and walked back live in
`deprecated/` with a one-paragraph post-mortem each.

Included:

- `penfold.recon.rmt_null_test` — primary lambda_2 ranker (Monte Carlo null).
- `penfold.recon.hunt_rmt_null` — fast empirical-null variant for large corpora.
- `penfold.recon.cg_dist_score` — secondary call-graph distance signal.
- `penfold.recon.libclang_extractor` — AST front-end for VIG / CFG extraction.
- `penfold.verify.frame_check` — OpenBSD canary-aware stack-frame verdict.
- `penfold.verify.fingerprint_locate` — locate functions in stripped binaries.
- `penfold.disclose.caller_bounds_detector` — pre-disclosure caller-bounds gate.
- `penfold.disclose.disclosure_template` — gate-enforced disclosure scaffold.
- `penfold.disclose.hallucination_check` — four-verifier draft cross-check.
- `penfold.harness.harness_gen` — `*_verify.c` skeleton generator.
- `penfold.harness.bsd_pwn` — BSD-side raw network primitives for live tests.
- `penfold.orchestrator.mkii_run` — state-file pipeline orchestrator.

Not included (see `deprecated/README.md` for why):

- `bayes_fuse` v1 / v2 / v3 — score-fusion experiments, all dropped at Wave 10.
- `rmt_score_nb` — non-backtracking variant, deprecated.
- `dom_score` — Tarjan dominator score, no signal on validation.
- `tda_score` — persistent-homology score, no signal on validation.
- `fanin_features` — deferred at borderline 0.557 AUROC.
- `cpg_ranker` — built but never validated as load-bearing.
- `refactor_regression` — niche, born-broken miss.
