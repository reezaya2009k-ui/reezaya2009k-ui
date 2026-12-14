# Wallet Migration Guide: Legacy Keys to Post-Quantum Keys

This guide explains the reasoning behind the migration simulator in
`pqweb3/wallet.py`. It is written for developers and wallet teams
thinking about the move from ECDSA/Ed25519-style keys to post-quantum
signatures. It is guidance for rehearsal and planning — not a claim
that this lab's code should ever hold real funds.

## The problem, precisely

A legacy wallet's security rests on the discrete logarithm problem.
Shor's algorithm solves it in polynomial time on a large fault-tolerant
quantum computer. Two exposure levels matter:

- **Public key already exposed.** The address has spent before, or the
  key was published. An attacker can work offline, at leisure, the
  moment suitable hardware exists. These accounts migrate first.
- **Public key still hidden behind a hash.** The address has only
  received. The attacker must wait for a spend to reveal the key — but
  that spend itself becomes a race, and "we will move when we need to"
  stops being a plan.

Add address reuse, long protection horizons, and high balances, and you
have the factors scored by `pqweb3/risk.py`. Run an inventory before
anything else:

```bash
python -m pqweb3 inventory --file assets.json
```

with entries like:

```json
[
  {"name": "hot wallet", "algorithm": "ecdsa", "public_key_exposed": true,
   "address_reused": true, "value_usd": 75000, "years_to_protect": 5},
  {"name": "cold storage", "algorithm": "ecdsa", "public_key_exposed": false,
   "value_usd": 200000, "years_to_protect": 10}
]
```

## Why pre-commitment matters

The subtle failure in a naive migration is timing. Suppose quantum
forgery of legacy signatures becomes possible before you migrate. An
attacker can then "migrate" your funds to their own post-quantum key,
and the chain cannot tell their authorisation from yours.

A hash commitment, published while the legacy key is still trustworthy,
breaks that ambiguity. You commit to the hash of your future
post-quantum public key today; when you later reveal it, anyone can
verify the target was fixed before forgery was possible. Chains and
protocols that support commitment registries, timelocked migration
intents, or account-abstraction key rotation can build on this. Where
they do not, the practical version is simpler: **migrate early, while
the legacy signature still means something.**

```bash
python -m pqweb3 commit --value "<your future pq public key root>"
# publish the commitment, keep the salt secret until reveal
```

## The rehearsed sequence

The simulator runs the same order a real migration should:

1. **Inventory and score.** Know which keys are exposed, reused, and
   valuable before touching anything.
2. **Generate the post-quantum wallet offline.** In production this is
   ML-DSA or SLH-DSA from a reviewed library, with a tested backup. In
   the lab it is a Merkle signer whose root is the public key.
3. **Pre-commit to the new public key** (above).
4. **Reveal and verify** the commitment matches the new key.
5. **Authorise from the legacy account** — the one step that depends on
   the old cryptography, done while it is still trusted — and have the
   new wallet sign an acceptance so both sides of the move are on record.
6. **Move the full balance, retire the legacy account, and never reuse
   it.** Partial moves leave exposed value behind; the simulator warns
   about exactly that. Small "test" amounts left on an exposed legacy
   key are still worth stealing later.

```bash
python -m pqweb3 migrate --name Alice --balance 100 --amount 100
python -m pqweb3 migrate --name Alice --balance 100 --amount 40   # see the leftover warning
```

Every step lands in a hash-chained audit log, so the record of the move
cannot be quietly edited afterwards.

## Choosing the target scheme (production)

| Scheme | Standard | Stateful? | Rough signature size | Notes |
|---|---|---|---|---|
| ML-DSA | FIPS 204 | No | ~2.4–4.6 KB | Lattice-based; the default choice for new systems |
| SLH-DSA | FIPS 205 | No | ~8–50 KB | Hash-based, conservative, large and slower |
| XMSS / LMS | RFC 8391 / 8554, SP 800-208 | **Yes** | ~2.5 KB | Hash-based; state reuse is catastrophic |
| Lamport (this lab) | — | One-time | 8 KB | Teaching construction only |

For key exchange and encryption, ML-KEM (FIPS 203) is the standard;
hybrid classical + post-quantum exchange is the common transition
pattern. This lab implements none of those — see the honest limits in
the README for why.

## Operational traps the lab is designed to surface

- **State rollback.** Stateful hash-based signers (and this lab's
  Merkle signer) break if an old state backup is restored. Backups of
  signing state are a liability, not a safety net. Prefer stateless
  schemes where operations cannot guarantee state discipline.
- **Signature exhaustion.** A height-3 signer has 8 signatures, total.
  Production parameters must be sized for the account's whole life, and
  the next migration planned before the last keys are spent.
- **Size and fees.** Post-quantum signatures are 40–400× larger than
  Ed25519. On-chain, that is block space and fees; account-abstraction
  batching and signature aggregation research exist because of it.
- **The long tail.** Forgotten wallets, unrotatable contracts, and
  keys whose owners cannot be reached are where value gets stranded.
  `can_rotate: false` in the risk assessor exists to make that visible
  early.
- **Harvest now, decrypt later.** Encrypted backups, key-exchange
  transcripts, and private data recorded today may be readable later.
  Migration planning covers data at rest, not only signing keys.

## Checklist

- [ ] Inventory every key: algorithm, exposure, reuse, value, horizon
- [ ] Score and rank; exposed + reused + valuable migrates first
- [ ] Choose standardised target schemes and reviewed libraries
- [ ] Generate new keys offline; test backup and recovery
- [ ] Pre-commit to new public keys while legacy keys are trusted
- [ ] Rehearse the full move on a testnet / simulator, including failure
- [ ] Move full balances; retire and never reuse legacy accounts
- [ ] Monitor for leftover funds arriving at retired addresses
- [ ] Plan the *next* rotation before signature budgets run out
