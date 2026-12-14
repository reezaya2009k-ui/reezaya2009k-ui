# Contributing

Thanks for helping make this lab better. The project has one job — teach
classic smart-contract vulnerabilities clearly and honestly — and every
contribution should serve that job.

## Ground rules

- **Education first.** New material must explain the attack and the fix in
  plain language. Code without the "why" doesn't belong here.
- **Vulnerable code stays labelled.** Anything intentionally exploitable
  lives in `contracts/vulnerable/`, carries an `EDUCATIONAL ONLY, DO NOT
  DEPLOY` header, and labels each flaw with its analyzer rule ID.
- **No fake safety claims.** Never describe the analyzer or the secure
  contracts as audit-grade. If a change affects what the analyzer can or
  cannot detect, update the limitations section of the README too.
- **Standard library only.** The analyzer must keep working with a bare
  Python 3.10+ install. No new runtime dependencies.
- **No external Solidity dependencies.** Contracts stay self-contained so
  they can be read top to bottom.

## Adding an analyzer rule

1. Add the rule to `analyzer/rules.py` with the next `SCS0xx` ID, a clear
   title, severity, description of the attack, and a concrete fix.
2. Implement the detector in `analyzer/engine.py`. Prefer a small,
   explainable heuristic over a clever one, and document its blind spots
   in a comment.
3. Add unit tests in `tests/test_analyzer.py`: at least one positive case,
   one negative (fixed-code) case, and any tricky edge case you handled.
4. If the bundled contracts should demonstrate the new pattern, update the
   vulnerable/secure pair and the expected counts in the README and tests.

## Adding a contract pair

1. Write the vulnerable version first, with labelled flaws.
2. Write the secure counterpart fixing exactly those flaws, documenting
   each change. Keep the two files structurally similar so readers can
   diff them.
3. Extend `contracts/README.md` and `docs/threat-model.md`.
4. The secure version must produce no high/medium analyzer findings; the
   bundled-contract tests will enforce this.

## Before you open a pull request

```bash
python -m unittest discover -s tests -v
python -m analyzer scan contracts/vulnerable   # expect exit 1, 16 findings
python -m analyzer scan contracts/secure       # expect exit 0
```

All tests must pass, and if finding counts changed, the README, examples,
and tests must agree with the new numbers (regenerate `examples/`).

## Reporting problems

For a bug in the analyzer or an error in the teaching material, open an
issue. For anything security-sensitive about this repository itself, see
[SECURITY.md](SECURITY.md). Please do not report the intentionally
vulnerable contracts as vulnerabilities — they are the curriculum.
