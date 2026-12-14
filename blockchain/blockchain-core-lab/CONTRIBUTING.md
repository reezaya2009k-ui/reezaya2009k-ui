# Contributing

Thanks for looking at Blockchain Core Lab. This is a learning project, so the
best contributions make the mechanics clearer, the tests stronger or the docs
more honest — not bigger.

## Getting set up

```bash
git clone <this-repo>
cd blockchain-core-lab
PYTHONPATH=src python -m unittest discover -s tests -v
python examples/demo.py
```

Python 3.10+ and nothing else; the project uses only the standard library.
Please keep it that way unless a change is specifically about the roadmap's
signature upgrade, which deserves its own discussion first.

## Guidelines

- **Keep it readable.** Prefer a clear name and a short comment explaining
  *why* over clever code. A learner should be able to follow every module
  top to bottom.
- **Test what you change.** New behavior needs a test; bug fixes need a test
  that fails before the fix. The suite runs in seconds — keep it that way by
  using low difficulty (2) in tests.
- **Be honest about limits.** If a change has a trade-off or a known gap,
  say so in the code or docs. This project documents its weaknesses on
  purpose; please don't quietly paper over one.
- **No fake features.** Don't add menus, commands or claims that don't do
  real work behind them.
- **Small, focused pull requests** with a plain-language description of what
  changed and why.

## Reporting bugs

Open an issue with the command you ran, what you expected and what happened.
If you found a way to make `validate` accept a tampered chain, that is
especially interesting — include the steps.

## Code of conduct

Be kind and direct. Assume good faith, critique code rather than people, and
remember many readers are learning this material for the first time.
