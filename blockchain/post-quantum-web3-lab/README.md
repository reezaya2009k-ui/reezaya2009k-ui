<div align="center">

<img src="./assets/banner.svg" width="100%" alt="Post-Quantum Web3 Lab — hash-based signatures, Merkle trees and wallet migration, by Mohammad Javad (Mmd 9946)" />

# ⚛️ Post-Quantum Web3 Lab

**A hands-on laboratory for the hash-based side of post-quantum security —
Lamport one-time signatures, Merkle-tree signatures, hash commitments,
wallet migration, and quantum risk scoring. Built from scratch on the
Python standard library, with the limits stated as plainly as the features.**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-2ea44f?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-34%20unittest-6d5cff?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Educational%20Lab-e11d48?style=for-the-badge)

**[Why](#why)** · **[Quick Start](#quick-start)** · **[How It Works](#how-it-works)** ·
**[Architecture](#architecture)** · **[Honest Limits](#honest-limits)** ·
**[Migration Guide](docs/migration-guide.md)** · **[Roadmap](docs/roadmap.md)**

</div>

---

> ⚠️ **Read this first.** This is an educational lab, not production
> cryptography. Nothing here is a NIST standard, nothing has been audited,
> and **no real funds should ever be protected by this code**. For real
> systems use standardised schemes — ML-KEM (FIPS 203), ML-DSA (FIPS 204),
> SLH-DSA (FIPS 205), or stateful XMSS/LMS — through reviewed libraries.
> What this lab gives you is the understanding underneath them: every
> construction is small enough to read in one sitting and honest enough
> to refuse the mistakes that break real deployments.

<a id="why"></a>

## Why this exists

Almost every wallet in Web3 today signs with ECDSA or Ed25519. Both rest
on the elliptic-curve discrete logarithm problem, which **Shor's
algorithm solves in polynomial time** on a large fault-tolerant quantum
computer. That machine does not exist yet, and nobody can honestly tell
you the year it will. But three facts make this worth learning now:

1. **Exposed public keys can be attacked offline.** Once an address has
   spent funds, its public key is public forever. A future quantum
   attacker does not need you online — they need your old transactions.
2. **Harvest now, decrypt later** applies to encrypted data and key
   exchange today: traffic recorded now can be opened later.
3. **Migration takes longer than the cryptography.** Inventories, key
   rotation, address formats, and user habits are the slow part. Teams
   that rehearse the move early will not be improvising under pressure.

Hash-based signatures are the most conservative answer we have: their
security rests only on a hash function behaving like a hash function.
This lab builds them from that single primitive so you can see exactly
what the production schemes (XMSS, LMS, SLH-DSA) are optimising — and
what statefulness costs when you get it wrong.

<a id="quick-start"></a>

## Quick Start

No dependencies. Python 3.10 or newer.

```bash
git clone https://github.com/reezaya2009k-ui/post-quantum-web3-lab.git
cd post-quantum-web3-lab

python -m pqweb3 demo          # the whole lab in one run
python examples/demo.py        # same ideas through the Python API
python -m unittest discover -s tests -v
```

```text
Post-Quantum Web3 Lab -- educational, not for real funds

Lamport one-time signature : VALID
  public key 16384 B, signature 8192 B
  second signature with same key: refused, as it must be
Merkle signature #0          : VALID (24672 B, 7 left)
...
Migration: 100.0 moved legacy1... -> pq1...
  legacy risk before: high (78/100), commitment verified: True,
  PQ signature verified: True
```

### Command line

```bash
# One-time Lamport key: sign once, and the key file is marked spent
python -m pqweb3 lamport-keygen --out keys.json
python -m pqweb3 lamport-sign   --key keys.json --message "hello" --out sig.json
python -m pqweb3 lamport-verify --key keys.json --message "hello" --sig sig.json
python -m pqweb3 lamport-sign   --key keys.json --message "again" --out sig2.json
# -> refused: this Lamport key has already signed a message

# Merkle tree with an inclusion proof
python -m pqweb3 merkle --leaves alice,bob,carol,dave --index 2

# Hash commitment: publish now, reveal later
python -m pqweb3 commit --value "my new pq root"
python -m pqweb3 verify-commit --value "my new pq root" --salt <salt> --commitment <hash>

# Quantum risk for one asset, with every scoring factor explained
python -m pqweb3 risk --algorithm ecdsa --exposed --reused --value-usd 75000 --years 5
python -m pqweb3 inventory --file assets.json --json

# Rehearse a legacy -> post-quantum wallet migration
python -m pqweb3 migrate --name Alice --balance 100 --amount 100
python -m pqweb3 migrate --name Alice --balance 100 --amount 40 --json
```

### Python API

```python
from pqweb3 import MerkleSigner, generate_keypair, verify

# Lamport: one key, one message, no exceptions
private, public = generate_keypair()
signature = private.sign(b"transfer 10 coins")
assert verify(public, b"transfer 10 coins", signature)
private.sign(b"a second message")   # raises OneTimeKeyReuseError

# Merkle signer: 2**height signatures under a single public root
signer = MerkleSigner(height=3)     # 8 signatures
sig = signer.sign(b"transaction #0")
assert MerkleSigner.verify(signer.root, b"transaction #0", sig)
print(signer.root_hex, signer.remaining)
```

<a id="how-it-works"></a>

## How it works

### 1. Lamport one-time signatures (`pqweb3/lamport.py`)

For each of the 256 bits of a message digest, the private key holds a
pair of secret random values; the public key is the hash of all 512.
Signing reveals one secret per pair — left for `0`, right for `1` — and
verification hashes the revealed secrets and compares. That is the
entire scheme, which is exactly its appeal: there is almost nothing to
break except the hash function.

The catch is in the name. Each signature reveals half the private key,
so a second signature leaks the other half wherever the digests differ,
and forgery becomes a mix-and-match exercise. This implementation marks
a key spent **before** producing its signature and refuses to sign
again, including after serialisation round-trips.

| Object | Size | Why |
|---|---|---|
| Private key | 16 KiB | 512 secrets × 32 B |
| Public key | 16 KiB | 512 hashes × 32 B |
| Signature | 8 KiB | 256 revealed secrets × 32 B |

### 2. Merkle trees and many-time signatures (`pqweb3/merkle.py`)

A Merkle tree hashes leaves pairwise up to one root; an inclusion proof
is `log2(n)` sibling hashes. Put one Lamport public key in each leaf and
the root becomes a many-time public key: each signature carries the
Lamport signature, that leaf's public key, and the authentication path
to the root. This is the core idea behind XMSS and LMS.

The price is **state**. The signer must remember which leaf it used
last, forever, across backups and restores — restoring an old state
file reuses one-time keys. The lab defends this two ways: the counter
advances before signing (a crash wastes a key instead of reusing one),
and loading a state file cross-checks the counter against the spent
flags and refuses inconsistent or rolled-back state.

A height-3 signer (8 signatures) produces 24,672-byte signatures here,
because the full Lamport public key travels with each one. Production
schemes use WOTS+ and hypertrees to shrink this dramatically; seeing
the unoptimised number is part of the lesson.

### 3. Hash commitments (`pqweb3/hashing.py`)

`commit(value)` returns a salted, domain-separated hash you can publish
today and open later. The random salt is what makes it hiding — without
it, low-entropy values can be brute-forced by hashing guesses. In the
migration flow, a commitment lets you fix your future post-quantum
public key **while your legacy key is still trusted**, so a later reveal
proves the target was chosen before any quantum forgery was possible.

All hashing in the project is domain-separated and length-prefixed, so
a hash made for one purpose can never be reinterpreted as another, and
`("ab", "c")` never collides with `("a", "bc")`.

### 4. Wallet migration simulator (`pqweb3/wallet.py`)

A rehearsal of the full move, with a hash-chained audit log:

```mermaid
sequenceDiagram
    participant L as Legacy account (ECDSA-style)
    participant Sim as Migration simulator
    participant PQ as PQ account (Merkle signer)
    Sim->>L: inventory + quantum risk score
    Sim->>PQ: generate signer, root = public key
    Sim->>Sim: publish commitment to PQ root
    Sim->>Sim: reveal + verify commitment
    L-->>Sim: authorise transfer (simulated legacy signature)
    PQ-->>Sim: sign acceptance (real hash-based signature)
    Sim->>Sim: verify signature against root, move balance
    Sim->>L: retire account, warn about leftovers
```

The legacy side is a labelled stand-in — there is no ECDSA and no chain
in this lab, and the report says so. The post-quantum side is real:
the acceptance signature is produced and verified by the Merkle signer
above. Partial migrations, overspends, and double migrations are
refused or warned about, because those are the mistakes that strand
funds in real migrations. See the
[migration guide](docs/migration-guide.md) for the full reasoning.

### 5. Quantum risk assessment (`pqweb3/risk.py`)

A transparent heuristic — not a prediction. Nobody knows when a
cryptographically relevant quantum computer arrives; this module scores
the factors that drive exposure either way: algorithm family (Shor vs
Grover vs post-quantum), public-key exposure, address reuse, protection
horizon, value at risk, and whether rotation is even possible. Every
point in the score is named in the report, so you can disagree with a
weight and change it.

```text
$ python -m pqweb3 risk --algorithm ecdsa --exposed --reused --value-usd 75000 --years 5
wallet: CRITICAL (88/100), threat: Shor
  - algorithm ecdsa: discrete log falls to Shor's algorithm (+55)
  - public key already exposed: offline attack possible (+15)
  - address reuse links balances and exposes the key (+8)
  - must stay safe 5+ years (+6)
  - value at risk $75,000 makes it a target (+4)
  -> treat this key as first in line for migration; do not add funds
  ...
```

<a id="architecture"></a>

## Architecture

```mermaid
flowchart TD
    CLI["CLI · python -m pqweb3"] --> LAM["Lamport OTS<br/>one key, one message"]
    CLI --> MER["Merkle tree + signer<br/>many keys, one root"]
    CLI --> MIG["Migration simulator<br/>commit → reveal → transfer"]
    CLI --> RISK["Risk assessor<br/>Shor / Grover / PQ"]
    MER --> LAM
    MIG --> MER
    MIG --> COM["Hash commitments"]
    MIG --> RISK
    LAM --> HASH["Domain-separated hashing<br/>SHA-256 · stdlib only"]
    MER --> HASH
    COM --> HASH
```

```text
post-quantum-web3-lab/
├── pqweb3/
│   ├── hashing.py    # domain-separated hashes, commitments
│   ├── lamport.py    # one-time signatures, reuse refusal
│   ├── merkle.py     # Merkle tree, proofs, many-time signer, state checks
│   ├── risk.py       # quantum risk scoring with explained factors
│   ├── wallet.py     # legacy -> PQ migration simulator, audit log
│   └── cli.py        # demo, keygen/sign/verify, merkle, commit, risk, migrate
├── tests/test_pqweb3.py   # 34 unittest cases
├── examples/demo.py
├── docs/
│   ├── migration-guide.md
│   └── roadmap.md
└── assets/banner.svg
```

<a id="honest-limits"></a>

## Honest limits

- **Not a standard, not audited, not production.** Lamport signatures as
  built here are a teaching construction. Real deployments should use
  ML-DSA / SLH-DSA / XMSS / LMS from reviewed libraries.
- **No lattice cryptography.** ML-KEM and ML-DSA are the mainstream
  post-quantum standards; implementing them correctly from scratch in a
  lab would teach the wrong lesson. This project covers the hash-based
  family, where a from-scratch implementation can actually be correct.
- **Stateful means fragile.** The Merkle signer must never reuse a leaf.
  The guards here catch rollback in a state file, but they cannot save
  you from copying the whole file before signing and restoring it after.
  That operational risk is why stateless SLH-DSA exists.
- **Sizes are large.** 8 KiB Lamport signatures and ~24 KiB Merkle
  signatures in this lab versus 64-byte Ed25519 signatures. On-chain,
  that is real bandwidth and fee pressure — a genuine open problem for
  Web3 migration, not a detail.
- **No real chain, no real ECDSA.** The legacy account and its
  authorisation step are simulated and labelled as such. Addresses
  (`legacy1…`, `pq1…`) are lab formats, not chain addresses.
- **Risk scores are heuristics.** They rank exposure; they do not date
  the arrival of quantum hardware, and the weights are judgement calls
  you are invited to argue with.
- **Side channels are out of scope.** No constant-time guarantees, no
  protection against a compromised machine, no secure key storage.
  Key files written by the CLI are plain JSON containing secrets —
  `.gitignore` keeps them out of commits, but guarding them is on you.

## Testing

```bash
python -m unittest discover -s tests -v   # 34 tests, stdlib unittest
```

Coverage includes signature validity and tampering, one-time reuse
refusal (including through the CLI key file), Merkle proofs for every
leaf of an odd-sized tree, signer exhaustion, rolled-back state
detection, commitment hiding/binding, risk-score ordering, full and
partial migrations, and CLI end-to-end flows.

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: [SECURITY.md](SECURITY.md). Planned work and deliberate
non-goals: [docs/roadmap.md](docs/roadmap.md).

## Author

Built by **Mohammad Javad** — Telegram [@Mmd_9946](https://t.me/Mmd_9946).
Part of a wider ecosystem of AI, security, and game projects; this lab is
the post-quantum corner of it.

## License

[MIT](LICENSE) © 2026 Mohammad Javad

## Protocol constants

Protocol metadata lives in `pqweb3/constants.py` and drives the package
version, CLI `--version` output, and the default Merkle height.
`PROTOCOL_UPGRADE_FREQUENCY = 7200` is a two-hour research-review cadence;
it never rotates keys or upgrades wallets automatically.
