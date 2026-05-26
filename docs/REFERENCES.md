# Mk II Pipeline — Consolidated References

Curated reference list for the Mk II vulnerability research pipeline. Each entry: citation, one-line "how used", tag.

Tag legend:
- **STUCK** — adopted and still part of the production pipeline (or production framing).
- **FAILED-TRANSFER** — tried as a scoring signal, did not transfer to CFG bug prediction at scale, deprecated.
- **METHODOLOGY** — methodological framing only, not a scoring signal.
- **TARGET-SOURCE** — OpenBSD source landmark where bugs were found / disclosed.
- **PRIOR-ART** — adjacent published work that frames a disclosure.
- **CLASSIFICATION** — CWE class used in disclosure text.

---

## Random matrix theory / spectral methods

- **Marchenko, V. A.; Pastur, L. A. (1967).** "Distribution of eigenvalues for some sets of random matrices." *Mathematics of the USSR-Sbornik* 1(4): 457–483.
  - How used: null-distribution model underneath `rmt_null_test`; observed CFG spectra are compared against the MP bulk to flag outlier eigenvalues that survive Wave 10 as the production primary ranker. {STUCK}

- **Wigner, E. P. (1955).** "Characteristic vectors of bordered matrices with infinite dimensions." *Annals of Mathematics* 62(3): 548–564.
  - How used: semicircle law as a sanity baseline for the null spectrum when the MP regime degenerates on small CFGs. {STUCK}

- **Krzakala, F.; Moore, C.; Mossel, E.; Neeman, J.; Sly, A.; Zdeborova, L.; Zhang, P. (2013).** "Spectral redemption in clustering sparse networks." *PNAS* 110(52): 20935–20940.
  - How used: non-backtracking matrix was the basis for `rmt_score_nb`; failed to transfer to CFG bug prediction across three corpus sizes (Wave 10 N=11,415 corpus collapsed the signal). Deprecated. {FAILED-TRANSFER}

## Graph methods

- **Tarjan, R. E. (1972).** "Depth-first search and linear graph algorithms." *SIAM Journal on Computing* 1(2): 146–160. (Dominator-tree machinery; see also Lengauer-Tarjan 1979.)
  - How used: basis for `dom_score`, which ranked candidates by dominator-tree depth/position. Did not transfer. Deprecated. {FAILED-TRANSFER}

- **Yamaguchi, F.; Golde, N.; Arp, D.; Rieck, K. (2014).** "Modeling and Discovering Vulnerabilities with Code Property Graphs." *IEEE S&P 2014*: 590–604.
  - How used: foundation of `cpg_ranker` built on Joern; used as the structural-query layer that feeds candidates into the spectral ranker. {STUCK}

- **Fiedler, M. (1973).** "Algebraic connectivity of graphs." *Czechoslovak Mathematical Journal* 23(2): 298–305.
  - How used: λ₂ of the VIG Laplacian fed `vig_lambda2` as a "anti-predictive" signal; the anti-predictive claim was withdrawn in Wave 10 as an N=5 fluke. λ₂ still appears as a feature in `rmt_null_test`. {STUCK as scoring component, FAILED-TRANSFER as standalone}

## Topology / persistence

- **Carlsson, G. (2009).** "Topology and data." *Bulletin of the AMS* 46(2): 255–308.
  - How used: persistent-homology features were the basis for `tda_score`; did not transfer to CFG bug prediction. Deprecated. {FAILED-TRANSFER}

## Proof complexity / fuzzing

- **Ilango, R. (2026).** "Effective Zero-Knowledge." *Cryptology ePrint Archive* 2025/1296.
  - How used: proof-complexity machinery (resolution complexity, Haken 1985 lineage) framed Paper 1; VIG Laplacian λ₂ proposed as a cheap proxy for clause-density-style ranking. Framing only. {METHODOLOGY}

- **Mucci, F. et al. (2025).** "SymbFuzz: Selective Symbolic Execution for Hardware Fuzzing." *MICRO 2025*. https://dl.acm.org/doi/full/10.1145/3725843.3756131
  - How used: motivated the plateau-driven angr-handoff design in Paper 2 (trigger symbolic exec at fuzzer plateau). {METHODOLOGY}

- **Wang et al. (2025).** "FuSS: Coverage-Plateau-Driven Concolic Boost." *ACM TECS 2025*. https://dl.acm.org/doi/10.1145/3760529
  - How used: software-side companion to SymbFuzz; directly adapted to OpenBSD routing daemons on Pi 400 + Debian VM in Paper 2. {METHODOLOGY}

- **Williams, R. R. (2025).** "A Little Memory Outweighs a Lot of Time." TIME(t) → SPACE(~√t) via Cook-Mertz pebbles.
  - How used: filed as Paper 3 angle for a future Pi-400 memory-bounded taint tracker; not implementable in the current pipeline. {METHODOLOGY}

## Disclosure / CVE prior art

- **CVE-2025-62875** — Matthias Gerstner (SUSE), OpenSMTPD `mproc_dispatch`, disclosed 2025-10-30.
  - How used: adjacent file in the same `mproc.c` translation unit as the m_get_sockaddr defense-in-depth note; cited as prior art establishing maintainer attention to this module. {PRIOR-ART}

## CWE classifications used in disclosures

- **CWE-120** — Buffer Copy without Checking Size of Input ("Classic Buffer Overflow").
  - How used: primary class assigned to the OpenSMTPD `m_get_sockaddr` defense-in-depth note. {CLASSIFICATION}

- **CWE-805** — Buffer Access with Incorrect Length Value.
  - How used: secondary class on the same `m_get_sockaddr` note, reflecting the missing length check rather than the copy itself. {CLASSIFICATION}

- **CWE-787** — Out-of-bounds Write.
  - How used: class assigned across the applymask-family unified hardening-notes draft (OSPFD-001, OSPF6D-001, OSPF6D-003, SNMPD-001). {CLASSIFICATION}

## OpenBSD source landmarks (TARGET-SOURCE)

- **usr.sbin/eigrpd/** — EIGRPD-001 live-confirmed pre-auth amd64 DoS, single packet, byte axis fixed at 0xff; only E2E live hack in the current batch. Awaiting upstream fix. {TARGET-SOURCE}
- **usr.sbin/ospf6d/** — OSPF6D-001 (applymask-family) **fixed in -current by Claudio Jeker, 2026-05**, MITRE CVE pending. OSPF6D-003 arm64 downgraded to hardening-class note (PAC + canary defang). {TARGET-SOURCE}
- **usr.sbin/ospfd/** — OSPFD-001 (applymask-family) **fixed in -current by Claudio Jeker, 2026-05**, MITRE CVE pending. {TARGET-SOURCE}
- **usr.sbin/snmpd/** — SNMPD-001 fixed by Martijn van Duren. {TARGET-SOURCE}
- **usr.sbin/slaacd/, sbin/dhcpleased/, sbin/dhcp6leased/** — Florian Obser lineage, prior-art-confirmed during Mk II first-pass screening; no new live bugs after Wave 10. {TARGET-SOURCE}
- **usr.sbin/smtpd/mproc.c v1.48** — `m_get_sockaddr` defense-in-depth note drafted 2026-05-25, awaiting compile-test + send. {TARGET-SOURCE}
- **usr.sbin/unbound/** — vendored from NLnetLabs upstream; hunt mode 3 candidates surfaced, not yet disclosed (vendoring boundary complicates patch flow). {TARGET-SOURCE}

## Author / lineage references

Maintainer attribution used to scope first-pass screening and prior-art search:

- **Florian Obser** — slaacd, dhcpleased, dhcp6leased, rad, unwind (autoconf / DHCP / router-advert / DNS-resolver lineage).
- **Claudio Jeker** — bgpd, ospfd, ospf6d, eigrpd, ldpd, rpki-client (routing-protocol lineage); committed the OSPFD-001 / OSPF6D-001 fixes in -current, 2026-05.
- **Theo de Raadt** — project lead; relevant here for stack-layout / canary / PAC posture decisions that defang OSPF6D-003 on arm64 and amd64.
- **Martijn van Duren** — snmpd, smtpd-related crypto; committed the SNMPD-001 fix.
- **Jason McIntyre (jmc@)** — man-page maintainer; not a code-path target but the canonical reviewer for any disclosure that touches docs.

---

## Cross-references

The following are project-internal companion documents to the methodology
that produced penfold. Where a public version exists, the public URL is given;
the rest live with the author and are referenced here only to identify which
artefact the citation came from.

- **Paper 5** — *Source UB Does Not Predict Live Exploit on OpenBSD's Current
  Compiler Stack-Layout Posture* (S. Thomas, 2026). Methodology paper; cites
  most of the academic references above. *Project-internal pending public
  release.*

- **Paper 8** — *The Calculator Discipline: A Taxonomy and Pre-Send Filter
  for AI-Assisted Vulnerability Disclosure Hallucinations* (S. Thomas, 2026).
  Published. [doi:10.5281/zenodo.20393083](https://doi.org/10.5281/zenodo.20393083) ·
  [HTML version](https://stuart-thomas.com/research/calculator-discipline/) ·
  [TriageForge summary](https://triageforge.co.uk/pages/case-study-calculator-discipline.html).
  §6 of that paper documents the four verifiers in
  `penfold.disclose.hallucination_check`.

- **The Empirical Council** — *Adversarial LLM Review with Hallucination
  Detection in Solo Security Research* (S. Thomas, 2026). Published.
  [doi:10.5281/zenodo.20167726](https://doi.org/10.5281/zenodo.20167726).
  Provides the Council-of-LLMs review pattern used as step 4 of the
  pre-disclosure gate.

- **macOS Security Research: A Complete Framework** (S. Thomas, 2026).
  Published. [doi:10.5281/zenodo.19855016](https://doi.org/10.5281/zenodo.19855016).
  Adjacent methodology in a different target class; cited for the six-phase
  workflow that penfold's `orchestrator` mirrors.

- **Wave 10 methodology correction.** Project-internal note that collapsed
  `rmt_score_nb`, `dom_score`, `tda_score`, and the `vig_lambda2`
  anti-predictive claim. Pending public write-up.

- **Pipeline state document.** Project-internal record of the Mk II
  pipeline's evolution. Pending public write-up.
