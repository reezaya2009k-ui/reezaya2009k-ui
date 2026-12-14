# Architecture

Blockchain Core Lab is deliberately small: seven modules, each owning one
idea. This document explains how they fit together and why the boundaries are
where they are.

## Modules

| Module | Responsibility |
| --- | --- |
| `transaction.py` | The `Transaction` dataclass, the `SYSTEM` sender constant, and canonical JSON serialization used for every hash. |
| `merkle.py` | Merkle root construction plus inclusion proofs (`merkle_proof` / `verify_proof`). |
| `block.py` | Block header, header hashing, proof-of-work mining. |
| `wallet.py` | Educational HMAC wallet: address derivation, signing, verification, wallet files. |
| `chain.py` | The chain: genesis, pending pool, mining, balances, full validation. |
| `storage.py` | JSON save/load; loading re-validates by default. |
| `cli.py` | `argparse` front end over the library; also hosts the demo. |

The dependency direction is one-way: `cli → storage/chain → block/wallet →
transaction/merkle`. Nothing reaches back upward, which keeps each module
testable in isolation.

## Data flow

```mermaid
sequenceDiagram
    participant U as User
    participant W as Wallet
    participant C as Blockchain
    participant F as chain.json
    U->>W: create_transaction(to, amount)
    W-->>U: signed transaction
    U->>C: add_transaction(tx)
    Note over C: checks amount, signature present,<br/>balance minus pending spends
    U->>C: mine_pending_transactions(miner)
    Note over C: prepends reward, builds Merkle root,<br/>searches nonce for proof of work
    C->>F: save_chain (JSON)
    U->>C: validate()
    Note over C: replays genesis → tip,<br/>re-checking every rule
```

## Hashing rules

- Every hash is SHA-256 over **canonical JSON** (sorted keys, compact
  separators), so the same data always hashes identically regardless of dict
  ordering.
- A transaction ID hashes all its fields *including* the signature.
- A block hash covers only the header: index, timestamp, previous hash,
  Merkle root, nonce, difficulty. Transactions are committed indirectly
  through the Merkle root — change one and the root, then the hash, then
  every following block's link all break.
- The Merkle tree pairs leaves left-to-right and duplicates the last node on
  odd levels (Bitcoin's convention). An empty block's root is SHA-256 of the
  empty string.

## Proof of work

Mining increments the nonce until the header hash starts with `difficulty`
zero hex digits. Difficulty is capped at 6 so a demo cannot accidentally
turn into an hours-long search; the default of 3 mines in well under a
second on ordinary hardware. There is no difficulty adjustment — the value
is fixed when the chain is created and recorded in each block header, and
validation checks each block against its own recorded difficulty.

## Balances and the pending pool

This is an account model: a balance is computed by replaying every confirmed
transaction. `add_transaction` compares the amount against the confirmed
balance **minus the sender's already-pending spends**, which is what stops
the same units being spent twice before mining. Pending *incoming* transfers
do not fund new spends — money is only spendable once mined.

The `SYSTEM` sender mints units and is used only for the genesis allocation
and mining rewards. `add_transaction` rejects `SYSTEM` transfers outright,
so the public API cannot forge new money.

## Validation checklist

`Blockchain.validate()` returns `(ok, errors)` and checks, from genesis to
tip:

1. Block indices are sequential; the genesis `previous_hash` is all zeros.
2. Each `previous_hash` equals the prior block's hash.
3. Each Merkle root matches the block's transactions.
4. Each block hash matches its header and meets its difficulty.
5. No duplicate transaction IDs anywhere in the chain.
6. Every amount is positive and finite.
7. Replaying balances in order, no sender ever spends more than they hold
   (`SYSTEM` excepted).

What validation **cannot** check is signature authenticity: HMAC verification
requires the sender's secret. That is the central, documented limitation of
the educational wallet — see `wallet.py` and the roadmap item to replace it
with Ed25519, after which this checklist gains an eighth item.

## Storage

The chain is one JSON document: difficulty, mining reward, blocks and the
pending pool. Plain JSON is a feature here — learners can read it, edit it
and watch validation react. `load_chain` validates by default and refuses
tampered files; `validate=False` exists for inspection tools like the CLI's
`show`/`validate` commands, which need to *report* problems rather than
refuse to open the file.

Wallet files are separate JSON documents containing the address and secret,
with a warning field. They are excluded by `.gitignore` patterns for the
common names, but the real protection is treating them like passwords.
