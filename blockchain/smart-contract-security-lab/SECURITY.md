# Security Policy

## What this project is — and is not

Smart Contract Security Lab is an **educational** project. It contains
contracts that are **deliberately vulnerable** (`contracts/vulnerable/`),
reference fixes (`contracts/secure/`), and a small heuristic static
analyzer. None of it is audited, and none of it should be deployed with
real funds or relied on to judge the safety of a real contract.

Because of that, the following are **not** security vulnerabilities in this
repository and do not need a security report:

- Exploitable flaws in `contracts/vulnerable/` — they are labelled
  teaching examples.
- False positives or false negatives in the analyzer — please open a
  regular issue with a minimal Solidity snippet so the heuristic (and its
  documented limitations) can be improved.
- The absence of a pattern from the rule set — feature requests are
  welcome as issues; see [CONTRIBUTING.md](CONTRIBUTING.md).

## What to report privately

Please report privately if you find something that could harm people who
use this repository as intended, for example:

- A secure example that is actually exploitable in a way its comments
  claim is fixed, which could mislead learners into unsafe patterns.
- Analyzer behaviour that executes untrusted code, writes outside the
  requested output path, or otherwise breaks its "read-only scanner"
  contract.
- Malicious or misleading content in the repository (compromised links,
  injected code, and similar).

## How to report

Contact the maintainer, **Mohammad Javad**, on Telegram at
[@Mmd_9946](https://t.me/Mmd_9946) with a description and, where possible,
a minimal reproduction. Please do not include real private keys, seed
phrases, or funds in any report — test on a local chain or testnet only.

## Supported versions

Only the latest state of the default branch is maintained. Fixes land
there; there are no backported releases.
