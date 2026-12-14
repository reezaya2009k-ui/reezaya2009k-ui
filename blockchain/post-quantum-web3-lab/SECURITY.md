# Security Policy

## Scope and expectations

Post-Quantum Web3 Lab is an **educational** project. It is not audited,
it is not a NIST-standard implementation, and it must not be used to
protect real funds, real keys, or real data. The README's
"Honest limits" section is part of this policy: limitations stated
there (large signatures, statefulness, no side-channel protection, no
secure key storage) are known and accepted for a lab.

That said, correctness bugs in the constructions are taken seriously —
a teaching lab that teaches a broken scheme is worse than none.

## Reporting a vulnerability

Please report privately rather than opening a public issue:

- Telegram: [@Mmd_9946](https://t.me/Mmd_9946) (Mohammad Javad)

Include what you found, how to reproduce it (a failing test is ideal),
and what you believe the impact is. You should get an acknowledgement
within a few days. There is no bug bounty; credit in the release notes
is gladly given.

## What counts as a security bug here

- A forged signature verifying, or a valid one being rejected
- Any path that signs twice with one Lamport key, including through
  serialisation, state restore, or the CLI key file
- Merkle proofs verifying for leaves not in the tree
- Commitments that can be opened to a different value, or brute-forced
  without the salt
- Migration steps that move funds without verification, or audit-log
  edits that go undetected
- Secrets leaking into logs, reports, or committed files by default

## What is out of scope

- Side-channel and timing attacks (no constant-time guarantees)
- Compromised-machine or malicious-operator scenarios
- The simulated legacy account — it is a labelled stand-in, not ECDSA
- Risk-score weights being debatable; open a normal issue or PR for
  those, with reasoning

## Supported versions

Only the latest release on the default branch is supported. Fixes land
there first; there are no long-term support branches.
