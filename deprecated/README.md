# deprecated/

Tools we built, validated honestly, and walked back. Each entry below names
the tool, what it tried, why we walked it back, and which Wave retired it.
No code lives in this directory — only the post-mortem. The code itself was
left in the original `tools/02_rank/` and `tools/01_recon/` trees so the
record stays auditable.

## bayes_fuse v1 / v2 / v3

What it tried: combine several spectral and structural signals into a single
Bayesian-fused score, on the hypothesis that the fused ranker would beat any
single component.

Why we walked it back: across three versions and a growing fixture, the fused
score never out-performed the simplest single component (`rmt_null_test`
standalone) on held-out validation. v3 added priors and a smarter calibration
loop and still lost. The 2-of-4 Council bias warning (ChatGPT + DeepSeek-fresh,
2026-05-25) was the trigger to stop and re-test.

Retired: Wave 10 (2026-05-25). See `findings/WAVE10_METHODOLOGY_CORRECTION.md`.

## rmt_score_nb — non-backtracking ranker (Krzakala 2013)

What it tried: replace the normalised-Laplacian lambda_2 with the
non-backtracking matrix's second eigenvalue, on the theory that the
non-backtracking spectrum is sharper on sparse graphs.

Why we walked it back: on CFGs of the sizes we care about (typical OpenBSD
function: 5-200 nodes), the non-backtracking variant produced more numerical
noise than useful signal. Validation showed no AUROC improvement and a real
loss on small graphs.

Retired: Wave 10 (2026-05-25).

## dom_score — Tarjan 1972 dominator score

What it tried: score functions by dominator-tree shape, on the assumption
that highly-imbalanced dominator trees correlate with hard-to-reason code
and therefore with bugs.

Why we walked it back: no signal on the validation corpus. The correlation
with bug labels was indistinguishable from zero.

Retired: Wave 10 (2026-05-25).

## tda_score — Carlsson 2009 persistent homology

What it tried: persistent-homology features over CFG sublevel filtration.
The hope was that higher-dimensional topological features would catch
bug-shaped functions that lambda_2 missed.

Why we walked it back: no signal on validation. Also expensive to compute,
which made it the easy cut once it failed to add value.

Retired: Wave 10 (2026-05-25).

## fanin_features

What it tried: rank by call-graph fan-in plus several derived features.

Why we walked it back: deferred at a borderline 0.557 AUROC. Not actively
harmful, but not strong enough to carry production weight, and we chose not
to ship a tool we couldn't recommend.

Retired: Wave 10 (2026-05-25).

## cpg_ranker

What it tried: a code-property-graph based ranker combining AST, CFG, and
data-flow signals into one weighted score.

Why we walked it back: built but never validated as load-bearing. We did not
run it as part of the load-bearing critical path on any disclosed bug. Ship
only what you've actually leaned on.

Retired: Wave 10 (2026-05-25).

## refactor_regression

What it tried: detect functions whose recent refactor changed their CFG
shape in a way our ranker flagged as more bug-shaped after the refactor.

Why we walked it back: niche use case and a born-broken implementation
(missed the obvious case it was meant to catch). Not worth fixing for the
small expected hit-rate.

Retired: Wave 10 (2026-05-25).
