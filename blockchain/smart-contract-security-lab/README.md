<div align="center">

<img src="./assets/banner.svg" width="100%" alt="Smart Contract Security Lab — Mmd / 9946" />

# Smart Contract Security Lab

**Learn the classic Solidity vulnerabilities by reading them, scanning them, and then reading the fix.**

![Solidity](https://img.shields.io/badge/Solidity-0.8.20-363636?style=for-the-badge&logo=solidity&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-2ea44f?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-unittest-6d5cff?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-00b4d8?style=for-the-badge)

**[Contracts](#contracts)** · **[Analyzer](#analyzer)** · **[Quick Start](#quick-start)** · **[Rules](#rules)** · **[Architecture](#architecture)** · **[Docs](#documentation)**

</div>

---

> [!WARNING]
> **Educational project — do not deploy any of this with real funds.**
> The contracts in `contracts/vulnerable/` are deliberately exploitable and
> exist only so you can study the flaws safely. The contracts in
> `contracts/secure/` show the standard fixes, but they are teaching
> examples, not audited production code. The analyzer is a small heuristic
> scanner: a finding is a prompt to review, and a clean scan is **not**
> proof that a contract is safe.

Most smart-contract security write-ups show you a vulnerable snippet and
then describe the fix in prose. This lab puts both sides in the repo, side
by side, and adds a tiny static analyzer — written with the Python standard
library only, so you can read every line of how it works — that finds the
same five anti-patterns in the vulnerable code and stays quiet (except for
one deliberate info-level note) on the fixed code.

## Contracts

Three small systems, each in a vulnerable and a secure version. Every flaw
in the vulnerable code is labelled in comments with the analyzer rule that
detects it, and each secure version documents exactly what changed and why.

| System | Vulnerable | Secure | What it teaches |
| --- | --- | --- | --- |
| Vault | [`VulnerableVault.sol`](contracts/vulnerable/VulnerableVault.sol) | [`SecureVault.sol`](contracts/secure/SecureVault.sol) | Reentrancy, unchecked calls, timestamp bonuses → checks-effects-interactions, guard, checked calls |
| Escrow | [`VulnerableEscrow.sol`](contracts/vulnerable/VulnerableEscrow.sol) | [`SecureEscrow.sol`](contracts/secure/SecureEscrow.sol) | `tx.origin` authorization, exact-timestamp refunds → `msg.sender`, deadline windows |
| Token | [`VulnerableToken.sol`](contracts/vulnerable/VulnerableToken.sol) | [`SecureToken.sol`](contracts/secure/SecureToken.sol) | `delegatecall` takeover, timestamp "randomness" → no dangerous surface, fixed rewards, core ERC-20 |

Scanning the bundled contracts gives a concrete before/after:

- `contracts/vulnerable/` — **16 findings** (8 high, 8 medium) across all five rules.
- `contracts/secure/` — **0 high/medium findings**, plus 1 info-level note
  asking you to review the escrow deadline window, which is exactly the
  kind of judgement call a scanner should surface rather than hide.

Sample reports are committed under [`examples/`](examples/) so you can see
the output format without running anything.

## Analyzer

The analyzer is a readable, heuristic scanner — pattern matching with
function-level context, not a compiler front end. It strips comments and
string literals first (so the teaching labels in the vulnerable contracts
don't trigger findings), collects state variables and function bodies, then
applies one detector per rule.

### Rules

| ID | Pattern | Severity | The fix in one line |
| --- | --- | --- | --- |
| SCS001 | External call before a state update, no reentrancy guard | high | Checks-effects-interactions + a mutex guard |
| SCS002 | Authorization with `tx.origin` | high | Authorize with `msg.sender` |
| SCS003 | `delegatecall` | high | Remove it, or pin an immutable, trusted target |
| SCS004 | Unchecked `.call` / `.send` return value | medium | Capture the success flag and `require` it |
| SCS005 | `block.timestamp` dependence | medium / info | No timestamp randomness or exact equality; generous deadline windows |

SCS005 is graded by context: timestamp feeding a hash, modulo, or exact
comparison is *medium*, while a deadline-style `>=` comparison is reported
at *info* level for review, because that use is usually fine.

## Quick Start

No installation and no third-party packages — Python 3.10+ is enough.

```bash
git clone <repository-url>
cd smart-contract-security-lab

# Scan the vulnerable contracts (exits 1: high-severity findings exist)
python -m analyzer scan contracts/vulnerable

# Scan the secure contracts (exits 0)
python -m analyzer scan contracts/secure

# JSON report to a file, for tooling or CI
python -m analyzer scan contracts --format json --output report.json

# List the rules with explanations and fixes
python -m analyzer rules

# Run the test suite
python -m unittest discover -s tests -v
```

### CLI reference

```text
python -m analyzer scan <path> [<path> ...] [--format markdown|json]
                       [--output FILE] [--fail-on SEVERITY|never]
python -m analyzer rules
```

Paths may be `.sol` files or directories (searched recursively).
`--fail-on` defaults to `high`: the command exits `1` when a finding at or
above that severity exists, which makes it usable as a CI gate, `0`
otherwise, and `2` on usage or I/O errors.

A finding looks like this in the Markdown report:

```markdown
### SCS001 · Reentrancy risk: external call before state update

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableVault.sol:33:28`
- **Code:** `payable(msg.sender).call{value: amount}("");`
- **Why it matters:** In withdraw(), an external call happens before state
  variable 'balances' is updated and no reentrancy guard was found; the
  receiver can re-enter with stale state.
- **Recommendation:** Follow checks-effects-interactions: update all state
  before the external call, and add a reentrancy guard (mutex) on functions
  that move value.
```

## Architecture

```mermaid
flowchart LR
    subgraph Contracts["Solidity contracts (teaching material)"]
        V["contracts/vulnerable/<br/>Vault · Escrow · Token<br/>labelled flaws"]
        S["contracts/secure/<br/>Vault · Escrow · Token<br/>documented fixes"]
    end

    subgraph Analyzer["analyzer/ — Python stdlib only"]
        CLI["cli.py<br/>scan · rules · exit codes"]
        ENG["engine.py<br/>strip comments/strings<br/>state vars + function bodies"]
        RULES["rules.py<br/>SCS001–SCS005 catalogue"]
        REP["report.py<br/>JSON / Markdown"]
        CLI --> ENG
        RULES --> ENG
        ENG --> REP
    end

    V -->|"scan"| CLI
    S -->|"scan"| CLI
    REP --> OUT["Report + CI exit code"]
    TESTS["tests/ — unittest<br/>per-rule + bundled-contract checks"] -.-> ENG
    TESTS -.-> CLI
```

The intended learning loop is just as small:

```mermaid
flowchart LR
    A["Read the vulnerable<br/>contract"] --> B["Run the analyzer"]
    B --> C["Match each finding<br/>to its label"]
    C --> D["Read the secure<br/>counterpart"]
    D --> E["Re-scan: findings<br/>are gone"]
    E --> F["Break it again<br/>yourself and re-scan"]
```

## Honest limitations

This is a teaching scanner, and it says so in every report it prints:

- It is **pattern matching with light context**, not semantic analysis. It
  does not resolve inheritance, imports, aliases, inline assembly, or
  cross-contract call graphs.
- Both **false positives and false negatives** are possible. A reentrancy
  guard with an unusual name, or a state write hidden in an internal
  function, can fool it in either direction.
- It covers **five classic patterns**, not the full vulnerability space
  (no oracle manipulation, access-control completeness, upgrade safety,
  economic attacks, and so on).
- For real work, use mature tooling (for example Slither or Foundry's
  analysis), write property-based tests, and get an independent audit
  before anything touches real funds.

## Documentation

- [`docs/threat-model.md`](docs/threat-model.md) — who the attacker is in
  each example, what they gain, and which assumption each fix restores.
- [`docs/roadmap.md`](docs/roadmap.md) — where this lab goes next, and what
  it deliberately will not become.
- [`contracts/README.md`](contracts/README.md) — a guided tour of the six
  contracts and how to compare them.
- [`SECURITY.md`](SECURITY.md) — how to report a problem with this repo
  itself (and why the vulnerable contracts are not "vulnerabilities" to
  report).
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to add a rule or a contract
  pair, with the tests that must come with it.

## Author

Built by **Mohammad Javad** — Telegram [@Mmd_9946](https://t.me/Mmd_9946).

## License

[MIT](LICENSE). The vulnerable examples are provided for education; the
license does not make them safe to deploy.

## Protocol constants

Analyzer and rule-set versions live in `analyzer/constants.py`. Every JSON
report embeds the analysis protocol, `RULESET_VERSION`, and the documented
upgrade-review frequency so results remain reproducible across releases.
