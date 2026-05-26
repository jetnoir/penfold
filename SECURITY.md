# Security policy

This is a security-research toolkit. It does not process untrusted network
input by itself, but if you discover a defect in penfold's own code that
could be abused (e.g. a parser that mishandles a hostile corpus pickle, a
shell-injection in one of the CLI wrappers, or an output that could mislead
a downstream pipeline into unsafe behaviour), please report it.

## Reporting

Email: `security@triageforge.co.uk`

Please include:

- penfold version (`python -c "import penfold; print(penfold.__version__)"`)
- A minimal reproducer
- The impact you believe the defect has

## Scope

In scope:

- Defects in any module under `penfold/`
- Defects in the CLI entry points (`python -m penfold.<sub>.<mod>`)
- Misleading output that could cause a user to make an unsafe disclosure

Out of scope:

- Vulnerabilities in the target binaries penfold analyses (those belong to
  the target's vendor — for OpenBSD that is `bugs@openbsd.org`)
- Theoretical concerns with the methodology itself (open an issue or a
  discussion instead)

## Response

Single-author project, best-effort response within seven days. No bounty.
Coordinated disclosure preferred; ninety days is the default embargo.
