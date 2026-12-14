# Roadmap

The lab grows by adding well-explained pattern pairs, not by becoming a
general-purpose audit tool. Items are ordered by teaching value.

## Done

- [x] Vault, escrow, and token in vulnerable + secure pairs, every flaw
      labelled with its analyzer rule ID.
- [x] Stdlib-only heuristic analyzer covering reentrancy (SCS001),
      `tx.origin` (SCS002), `delegatecall` (SCS003), unchecked calls
      (SCS004), and timestamp dependence (SCS005).
- [x] CLI with Markdown/JSON reports and CI-friendly exit codes.
- [x] `unittest` suite: per-rule positive/negative cases plus
      bundled-contract guarantees (vulnerable triggers every rule; secure
      has no high/medium findings).
- [x] Threat model and contributing/security docs.

## Next

- [ ] **More pattern pairs**, each with the same vulnerable/secure/analyzer
      treatment:
  - [ ] Integer overflow in pre-0.8 style code (and why 0.8 checks help
        but `unchecked` blocks re-open the door).
  - [ ] Unprotected `selfdestruct` / initializer front-running.
  - [ ] Weak randomness from `blockhash` and other predictable seeds.
  - [ ] Denial of service via unbounded loops and reverting receivers
        (push vs. pull payments).
  - [ ] Missing access control on sensitive functions.
- [ ] **Analyzer depth**: track state writes inside internal functions
      called after an external call; recognise more guard idioms; report
      the exact state variable and call site pairing for SCS001.
- [ ] **Exploit walkthroughs**: Foundry-style tests on a local chain that
      actually drain `VulnerableVault` and fail against `SecureVault`, so
      learners see the attack execute, not just described. Local/testnet
      only, with the same do-not-deploy warnings.
- [ ] **SARIF output** so findings can surface in GitHub code scanning,
      alongside the existing JSON/Markdown reports.

## Later / maybe

- [ ] A small static site that renders the vulnerable/secure diffs with
      findings annotated inline.
- [ ] Persian translations of the README and threat model, matching the
      maintainer's other learning material.
- [ ] Optional comparison mode: run the lab analyzer and a mature tool
      (e.g. Slither) on the same contracts and explain where they differ —
      as a lesson in tool limits, not a competition.

## Deliberately not planned

- Becoming a production audit tool or claiming audit-grade coverage.
- Adding third-party runtime dependencies to the analyzer.
- Deploying any example contract to a public network with real value.
- "Fixing" the vulnerable contracts — they are the curriculum; fixes live
  in `contracts/secure/`.
