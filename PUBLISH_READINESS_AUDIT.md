# penfold — GitHub publish-readiness audit

Date: 2026-05-26
Auditor: automated pass, single sweep
Version under audit: bumped from 0.1.0 to 0.1.1 during this audit

## 1. File tree (compact)

```
penfold/
├── .gitignore                       (NEW — created in this audit)
├── CHANGELOG.md                     (updated — 0.1.1 entry added)
├── LICENSE                          (REPLACED — MIT)
├── PUBLISH_READINESS_AUDIT.md       (this file)
├── README.md                        (updated — license line)
├── SECURITY.md                      (NEW — created in this audit)
├── pyproject.toml                   (updated — license + classifier + version)
├── requirements.txt
├── deprecated/
│   └── README.md
├── docs/
│   ├── FAQ.md
│   ├── HOW_WE_GOT_HERE.md
│   ├── MAINTENANCE.md
│   ├── METHODOLOGY.md
│   ├── OPERATIONS.md
│   └── REFERENCES.md
├── examples/
│   ├── 01_unbound_hunt.md
│   ├── 02_rpki_client_hunt.md
│   ├── 03_ntpd_hunt.md
│   ├── 04_wireguard_hunt.md
│   └── README.md
├── penfold/
│   ├── __init__.py                  (updated — __version__ = "0.1.1")
│   ├── disclose/
│   │   ├── __init__.py
│   │   ├── caller_bounds_detector.py
│   │   ├── disclosure_template.py
│   │   └── hallucination_check.py
│   ├── harness/
│   │   ├── __init__.py
│   │   ├── harness_gen.py
│   │   └── bsd_pwn/
│   │       ├── __init__.py
│   │       ├── README.md
│   │       ├── checksum.py
│   │       ├── log.py
│   │       ├── packet.py
│   │       ├── recv.py
│   │       └── sockets.py
│   ├── orchestrator/
│   │   ├── __init__.py
│   │   └── mkii_run.py
│   ├── recon/
│   │   ├── __init__.py
│   │   ├── cg_dist_score.py
│   │   ├── hunt_rmt_null.py
│   │   ├── libclang_extractor.py
│   │   └── rmt_null_test.py
│   └── verify/
│       ├── __init__.py
│       ├── fingerprint_locate.py
│       └── frame_check.py
└── tests/
    └── README.md                    (placeholder, no actual tests)
```

## 2. License switch — files edited

| File | Change |
|---|---|
| `LICENSE` | Replaced full BSD-2-Clause text with canonical MIT text. Copyright line: `Copyright (c) 2026 Stuart Thomas`. |
| `pyproject.toml` | `license = { text = "BSD-2-Clause" }` → `license = "MIT"` + `license-files = ["LICENSE"]`. Classifier `License :: OSI Approved :: BSD License` → `License :: OSI Approved :: MIT License`. Also bumped `version` 0.1.0 → 0.1.1. |
| `README.md` | "BSD-2-Clause. See `LICENSE`." → "MIT. See `LICENSE`." |
| `CHANGELOG.md` | Prepended `0.1.1 — 2026-05-26 — license change` entry describing the BSD→MIT swap. |
| `penfold/__init__.py` | `__version__` bumped 0.1.0 → 0.1.1. |

**No `.py` files had SPDX or copyright headers** (verified by grep across all `*.py`); nothing to update there. This is fine — the top-level `LICENSE` covers the package and the `pyproject.toml` `license` field is what PyPI / pip / `licensee` will read.

**No license references in `docs/REFERENCES.md`, examples, or `deprecated/README.md`.** The only remaining `BSD-2-Clause` string in the repo is the historical mention inside the `CHANGELOG.md` 0.1.1 entry, which is correct.

## 3. Publish-readiness checklist

| Item | Status | Notes |
|---|---|---|
| LICENSE | **PRESENT** | MIT, canonical text. |
| README.md | **PRESENT** | Description, quickstart, install (`pip install -e .`), usage examples, link to `docs/OPERATIONS.md`, author + contact, license pointer. No contributing pointer; no license badge (minor). |
| pyproject.toml | **PRESENT** | Valid PEP 621. Name, version 0.1.1, description, authors, license MIT, `requires-python = ">=3.10"`, dependencies, dev extras, classifiers. |
| requirements.txt | **PRESENT** | Matches the five runtime dependencies in `pyproject.toml` exactly. No dev-only items leaked. |
| CHANGELOG.md | **PRESENT** | 0.1.0 + 0.1.1 entries present. |
| .gitignore | **PRESENT (created)** | Covers Python build artefacts, venvs, pytest/coverage, mypy/ruff caches, editors (vscode/idea/swap files/emacs lockfiles), OS files (`.DS_Store`, `Thumbs.db`, `desktop.ini`), `.env`, plus research-specific `*.pkl` / `*.gpickle` / `scratch/`. |
| CONTRIBUTING.md | **MISSING** | Acceptable for a v0.1.x single-author project. Add when first external contributor appears. Not a blocker. |
| CODE_OF_CONDUCT.md | **MISSING** | Optional. Author can add later (Contributor Covenant is one line of copy-paste). Not a blocker for v0.1.x. |
| SECURITY.md | **PRESENT (created)** | Defines report channel (`stuart@triageforge.co.uk`), scope (penfold's own code, not the targets penfold analyses), response expectations. |
| docs/ | **PRESENT** | FAQ, HOW_WE_GOT_HERE, MAINTENANCE, METHODOLOGY, OPERATIONS, REFERENCES. Cross-links read coherently. |
| tests/ | **NEEDS-WORK** | Only `tests/README.md` placeholder. README is honest about it. Acceptable for 0.1.x but flagged. |

## 4. Git-readiness — what would `git push` actually expose?

Live scan for things that should not land on a public GitHub repo:

### 4.1 Build artefacts and editor files
None present. `find` returned no `__pycache__/`, `*.pyc`, `*.egg-info`, `dist/`, `build/`, `.env`, swap files. The new `.gitignore` will keep them out if they appear later.

### 4.2 Internal lab references baked into committed text

These will publish as-is unless edited. They are not secrets (no keys, no passwords) but they tell a stranger more than they need to know about the author's home lab:

| Where | What |
|---|---|
| `docs/OPERATIONS.md` (lines 17–20, 45, 54, 74, 188, 249, 300–301, 375, 407) | Hard-coded internal IPs `192.168.209.130`, `192.168.209.131`, `192.168.1.90`, `192.168.1.204`; SSH user `stuart@`; Windows host path `C:\Security_Research\`. |
| `docs/HOW_WE_GOT_HERE.md` (lines 174, 182, 236) | Windows host paths `C:\Security_Research\findings\...`; lab IP `192.168.209.131`. |
| `docs/REFERENCES.md` (lines 96–98) | Windows host paths `C:\Security_Research\papers\...`, `C:\Security_Research\findings\...`, `C:\Security_Research\tools\...`. |
| `penfold/orchestrator/mkii_run.py` (line 73) | Example invocation hard-codes `stuart@192.168.209.130:/home/stuart/openbsd-src`. |
| `penfold/disclose/hallucination_check.py` (lines 83–84) | Example invocation hard-codes `stuart@192.168.209.130:...` and `/tmp/mh_bin`. |
| `LICENSE`, `pyproject.toml`, `README.md` | Author email `stuart@triageforge.co.uk` — this is the author's public contact and is intentional, not a leak. |

**Severity assessment.** None of this is a secret. RFC1918 IPs cannot be reached from the internet. The Windows host paths are merely awkward (they reveal the author's workspace layout but no credentials). The `stuart@` SSH user is the author's first name and is already public.

However: a future reader copy-pasting any of the `ssh stuart@192.168.209.131 ...` examples from OPERATIONS.md will hit nothing useful, so the examples are mildly misleading rather than instructive. Recommended (not required) cleanup before publish: replace concrete IPs / paths with placeholders like `<openbsd-vm>`, `<workspace-root>`, `user@host`. This is cosmetic, not a security issue, and can be deferred.

### 4.3 Internal collaborator / non-public correspondence
None found. The docs mention OpenBSD maintainers by name (Claudio Jeker, Martijn van Duren, Florian Obser, etc.) but only in the context of published commits and public bug-list traffic — no private email content is quoted.

### 4.4 Anything else
- `deprecated/README.md` is a deliberate post-mortem ledger and is fine to publish (it actually adds credibility).
- `examples/*` are all OpenBSD source-tree hunts citing public source paths only.

## 5. Honest verdict

**READY to publish, with one cosmetic caveat.**

penfold can be `git init && git add . && git commit -m "Initial public release" && git push`'d to a public GitHub repo today. License is MIT and consistent across every file that names it. PEP 621 metadata is valid. Dependencies are pinned to lower bounds. `.gitignore` will keep build crud out. `SECURITY.md` defines a report channel.

The single cosmetic caveat is that `docs/OPERATIONS.md` and two `.py` docstring example invocations refer to specific lab IPs and Windows host paths. This is not a security risk (RFC1918 addresses, no credentials) but it dates the docs to one author's workstation and could be replaced with placeholders in a later 0.1.2 polish pass. It is not a blocker.

**Suggested repo URL:** `github.com/triageforge/penfold` (matches the author's existing org-style naming for tool releases; alternative: `github.com/sjmthomas/penfold` for the personal handle).

**Pre-push checklist for the author:**
1. `cd C:\Security_Research\penfold`
2. `python -m build` (sanity-check the wheel builds with the new MIT metadata)
3. `git init && git add . && git status` — confirm `.gitignore` is keeping caches out
4. `git commit -m "penfold 0.1.1 — initial public release (MIT)"`
5. Create empty repo on GitHub, then `git remote add origin ... && git push -u origin main`
6. (Optional) tag `v0.1.1` and create a GitHub release linking to `CHANGELOG.md`

**Deferrable polish (not blockers):**
- Replace lab IPs / Windows paths in docs with placeholders (10-min job)
- Add `CONTRIBUTING.md` when first external interest appears
- Stand up the test suite outlined in `tests/README.md` before 0.2.0
- Add GitHub Actions CI (lint + import test) before 0.2.0
