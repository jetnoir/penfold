# penfold

Tools we use to hunt vulnerabilities in OpenBSD-shaped C codebases. Honest
about what they do and don't.

The name is a Danger Mouse reference. Penfold is the hamster: modest, helpful,
scope-aware, occasionally indispensable, prone to saying "oh crumbs" when
things go sideways. That is roughly the right mental model for these tools.

## What this is

A small Python package that bundles the recon, verify, and disclosure
discipline tools we built and validated during a 13-day OpenBSD
vulnerability-research campaign in May 2026. The campaign produced four
disclosed bugs (OSPFD-001, OSPF6D-001, SNMPD-001, EIGRPD-001) and one body of
methodology lessons; the tools here are the parts that survived the
walk-back-anything-that-doesn't-replicate discipline at Wave 10.

## What it isn't

- Not a fuzzer. It does not generate inputs or run targets.
- Not a symbolic executor. It does not reason about path conditions.
- Not a bug finder by itself. It surfaces candidate functions a human triages.

The flow is: rank a corpus, audit the top-N by hand, generate a `*_verify.c`
skeleton, run the skeleton under ASAN, check the frame with `frame_check`,
and only then consider live testing and disclosure. Every step has a gate
that defaults to "no" — penfold prefers to under-claim.

## Quickstart

```
pip install -e .

# Score every function in a libclang-extracted corpus and emit a JSON ranking:
python -m penfold.recon.hunt_rmt_null my_corpus.pkl ranked.json

# Or, for a single CFG with a proper Monte Carlo null:
python -m penfold.recon.rmt_null_test some_function.gpickle --K 1000 --json

# Verify a candidate's stack frame on a real binary:
python -m penfold.verify.frame_check /usr/sbin/ospf6d \
    --arch x86_64 --function lsa_check \
    --buf-offset -80 --buf-size 16 --oob-size 16
```

The orchestrator chains the gates with a JSON state file:

```
python -m penfold.orchestrator.mkii_run init --bug-id MYBUG-001 --daemon mydaemon
python -m penfold.orchestrator.mkii_run status
```

See `docs/OPERATIONS.md` for the full workflow.

## Scope

- Target class: OpenBSD-shaped C — kernel and userland daemons that follow
  the OpenBSD compiler-and-libc posture (stack canary at `[rbp-8]`, PAC on
  arm64, `imsg`-style IPC, event-loop dispatch). Most of the tools generalise
  to other BSDs and to Linux C with minor knob changes; the canary pattern in
  `frame_check` is the one place this assumption is hard-coded.
- Stage: 0.1.2. Working tools, no formal release cadence, no CI yet. Tests
  are the next thing to add — see `tests/README.md`.

## Provenance and honest scope notes

Extracted from a 13-day OpenBSD research campaign in May 2026. The
methodology lessons — including the seven defect-absorption mechanisms that
explain why source-level UB does not predict live exploit on OpenBSD's
current binaries — are documented in `docs/METHODOLOGY.md` and
`docs/HOW_WE_GOT_HERE.md`. Tools we tried and walked back are listed with
post-mortems in `deprecated/README.md`. The primary production ranker is
`rmt_null_test`; everything else is a secondary signal or a downstream gate.

## Author

Stuart Thomas, TriageForge. `stuart.thomas@triageforge.co.uk` ·
[stuart-thomas.com](https://stuart-thomas.com) ·
[triageforge.co.uk](https://triageforge.co.uk) ·
ORCID [0009-0008-4518-0064](https://orcid.org/0009-0008-4518-0064).

## Acknowledgements

penfold exists because of work other people did and let us build on.

**OpenBSD project.** The campaign that produced these tools ran against the
OpenBSD tree. The four landed disclosures (OSPFD-001, OSPF6D-001, SNMPD-001,
EIGRPD-001) were handled by the project's maintainers in their public
capacity — Claudio Jeker (`cjeker@`) committed the OSPFD-001 and OSPF6D-001
fixes in `-current` on 2026-05-19; Martijn van Duren (`martijn@`) committed
the SNMPD-001 fix on 2026-05-21; Theo de Raadt (`deraadt@`) and Tobias
Brunner (`tb@`) signed off the patches. None of these people endorse penfold
or have any involvement with this package; they are credited here only for
the work of theirs that made the methodology lessons in penfold possible.

**Companion methodology.** penfold ships with a four-verifier pre-disclosure
gate (`penfold.disclose.hallucination_check`). The taxonomy and the broader
case for routine pre-send discipline are documented in:

- *The Calculator Discipline — A Taxonomy and Pre-Send Filter for AI-Assisted
  Vulnerability Disclosure Hallucinations* (S. Thomas, 2026).
  [doi:10.5281/zenodo.20393083](https://doi.org/10.5281/zenodo.20393083) ·
  [Full paper](https://stuart-thomas.com/research/calculator-discipline/) ·
  [TriageForge summary](https://triageforge.co.uk/pages/case-study-calculator-discipline.html)

- *The Empirical Council — Adversarial LLM Review with Hallucination
  Detection in Solo Security Research* (S. Thomas, 2026).
  [doi:10.5281/zenodo.20167726](https://doi.org/10.5281/zenodo.20167726)

- *macOS Security Research: A Complete Framework* (S. Thomas, 2026).
  [doi:10.5281/zenodo.19855016](https://doi.org/10.5281/zenodo.19855016)

**Third-party libraries.** penfold depends on
[libclang](https://clang.llvm.org/docs/LibClang.html) (LLVM Project),
[NumPy](https://numpy.org/) and [SciPy](https://scipy.org/) (NumFOCUS),
[NetworkX](https://networkx.org/) (NetworkX developers), and
[pyserial](https://pythonhosted.org/pyserial/). Each is the work of its
respective authors and is used under its own licence. Their inclusion as
dependencies is not an endorsement of penfold by their maintainers.

**Prior art on the published methodology.** See `docs/REFERENCES.md` for the
full citation list: Marchenko-Pastur (1967), Wigner (1955), Krzakala et al.
(2013), Tarjan (1972), Yamaguchi et al. (CPG 2014), Fiedler (1973), Carlsson
(2009), and the proof-complexity / fuzzing line that frames the methodology
papers (Ilango 2026, Mucci et al. 2025, Wang et al. 2025, Williams 2025).

## License

BSD 2-Clause. See [`LICENSE`](LICENSE).

## Status

0.1.2. Working tools, no formal release process yet. The package installs
cleanly with `pip install -e .` and each module runs as `python -m
penfold.<sub>.<mod>`. Tests, CI, and a published wheel are on the to-do list.
