# Contributing

Thanks for looking. This is a small, dependency-free teaching lab, and
contributions that keep it small, correct, and honest are very welcome.

## Ground rules

- **Standard library only.** If a change needs a third-party package,
  it belongs in an example or a separate experiment, not the core.
- **Honesty over features.** No production claims, no "quantum-proof"
  language, no silently simulated steps. If something is a stand-in,
  label it in code, output, and docs — the migration simulator's legacy
  authorisation is the model to follow.
- **Tests prove it.** New behaviour needs `unittest` coverage, including
  the failure mode: tampered signatures, reused keys, rolled-back
  state, refused operations.
- **Readable over clever.** Each module should stay small enough to
  read in one sitting, with the reasoning in the docstrings.

## Development

```bash
git clone https://github.com/reezaya2009k-ui/post-quantum-web3-lab.git
cd post-quantum-web3-lab
python -m unittest discover -s tests -v
python -m pqweb3 demo
```

Python 3.10+. No build step, no virtualenv required (though one never
hurts). Key/state files produced by the CLI contain secrets and are
gitignored — never commit them, and never paste a real private key into
an issue.

## Pull requests

1. Describe the construction or fix and cite a reference where one
   exists (RFC, FIPS, paper).
2. Add or update tests; make sure the full suite passes.
3. Update the README/docs if behaviour, sizes, or limits change.
4. Keep the diff focused — one idea per PR.

## Good first contributions

- WOTS+ implementation with comparison tests (see `docs/roadmap.md`)
- Additional risk-assessor factors with explained weights
- CLI ergonomics and error messages
- Documentation fixes and clearer explanations

## Security issues

Do not open a public issue for a vulnerability in the constructions or
the state handling. See [SECURITY.md](SECURITY.md).
