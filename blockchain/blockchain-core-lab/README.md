<p align="center">
  <img src="assets/banner.svg" alt="Blockchain Core Lab — Mmd / 9946" width="100%">
</p>

# Blockchain Core Lab

A small, readable blockchain you can actually run, break and learn from —
written in pure Python standard library, with no dependencies to install.

I built this to understand how the pieces of a blockchain fit together
without a framework hiding them: how a block commits to its transactions
through a Merkle root, why changing one number invalidates everything after
it, what proof of work really costs, and where a naive wallet design falls
short compared to real cryptography. If you are learning the same things,
clone it, run the demo, then open the JSON file and tamper with it. Watching
`validate` catch you is the whole point.

> **Honest scope:** this is an educational, single-node model. There is no
> networking, no peer consensus and no real money. Wallet signatures use
> HMAC-SHA256, which is symmetric — verification needs the same secret that
> signed — so they demonstrate signing and tamper-detection but cannot give
> the public verifiability that ECDSA/Ed25519 gives real chains. That
> limitation is documented in the code, not hidden. Do not use this for
> anything of value.

## What is inside

- **Blocks** linked by SHA-256 hashes, with a genesis block and a header
  that commits to index, timestamp, previous hash, Merkle root, nonce and
  difficulty.
- **Transactions** with sender, recipient, amount, timestamp, note and a
  wallet signature; the transaction ID is a hash of its full contents.
- **Merkle tree** over transaction IDs, including inclusion proofs you can
  generate and verify.
- **Proof of work** mining with configurable difficulty (each extra leading
  zero makes the search roughly 16× longer — try it).
- **Mempool rules** that reject overspending, double-spends inside the
  pending pool, unsigned transfers and forged `SYSTEM` transactions.
- **Chain validation** that re-checks every rule from genesis to tip and
  explains each problem in plain language.
- **Educational wallet** that creates an address, signs transfers and
  verifies its own signatures.
- **JSON storage** you can read and edit by hand, plus a CLI covering the
  full create → transfer → mine → validate loop.
- **Unit tests** (`unittest`, stdlib only) covering the Merkle tree, wallet,
  mining, tamper detection, storage and the CLI end to end.

## Quick start

Requires Python 3.10 or newer. Nothing to install for the demo:

```bash
git clone <this-repo>
cd blockchain-core-lab
python examples/demo.py
```

You should see two wallets created, a genesis allocation, a signed transfer,
a mined block and a final `Chain valid: True`.

Prefer a real install? That works too:

```bash
pip install .
blockchain-core-lab demo
```

## Using the CLI

```bash
export PYTHONPATH=src   # skip this if you installed the package

python -m blockchain_core_lab wallet --out alice.json
python -m blockchain_core_lab wallet --out bob.json
python -m blockchain_core_lab init --file chain.json --difficulty 3 --genesis-to <alice-address>
python -m blockchain_core_lab transfer --file chain.json --wallet alice.json --to <bob-address> --amount 25 --note "first transfer"
python -m blockchain_core_lab mine --file chain.json --miner <alice-address>
python -m blockchain_core_lab balance --file chain.json --address <bob-address>
python -m blockchain_core_lab show --file chain.json
python -m blockchain_core_lab validate --file chain.json
```

A transfer sits in the pending pool until a block is mined; mining also pays
the miner a reward of 50 units. Wallet files contain the signing secret, so
treat them like passwords — even though this chain is only for learning, the
habit is the right one.

### A good first experiment

1. Run the session above and `validate` — it passes.
2. Open `chain.json` and change any confirmed `amount`.
3. Run `validate` again. It fails, and the error tells you exactly which
   check caught the edit (Merkle root first, then the block hash).

That cascade — one edited number breaking the root, the hash and every link
after it — is the core idea behind blockchain tamper-evidence.

## How it works

```mermaid
flowchart LR
    W[Wallet<br/>secret + address] -->|signs with HMAC-SHA256| TX[Transaction]
    TX -->|balance &amp; rule checks| MP[Pending pool]
    MP -->|+ mining reward| B[Block]
    B --> MR[Merkle root<br/>over tx IDs]
    MR --> H[Header hash<br/>SHA-256]
    H --> POW{Hash starts with<br/>difficulty zeros?}
    POW -->|no: nonce += 1| H
    POW -->|yes| C[(Chain<br/>JSON file)]
    C --> V[validate<br/>re-checks every rule]
```

Each block header contains the previous block's hash, so the blocks form a
chain that cannot be quietly rewritten: editing an old block changes its
hash, which breaks the next block's `previous_hash`, and so on to the tip —
unless the attacker re-mines every block, which is exactly the work proof of
work is meant to make expensive.

More detail, including the validation checklist and design trade-offs, is in
[docs/architecture.md](docs/architecture.md). Planned next steps (real
Ed25519 signatures first) are in [docs/roadmap.md](docs/roadmap.md).

## Project structure

```text
blockchain-core-lab/
├── assets/banner.svg            # animated project banner
├── docs/
│   ├── architecture.md          # design, data flow, validation rules
│   └── roadmap.md               # honest next steps
├── examples/demo.py             # run the demo without installing
├── src/blockchain_core_lab/
│   ├── block.py                 # block header, hashing, mining
│   ├── chain.py                 # mempool, balances, validation
│   ├── cli.py                   # command-line interface
│   ├── merkle.py                # Merkle root + inclusion proofs
│   ├── storage.py               # JSON save/load with validation
│   ├── transaction.py           # transaction model + canonical JSON
│   └── wallet.py                # educational HMAC wallet
└── tests/test_blockchain.py     # unittest suite
```

## Running the tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite covers Merkle proofs (including odd leaf counts), signature
tampering, double-spend attempts, validation after editing confirmed data,
JSON round-trips, refusal to load a tampered file, and a full CLI session.

## Limitations, plainly

- **HMAC signatures are not public-key signatures.** Only the secret holder
  can verify, so `validate` checks structure, hashes, proof of work, Merkle
  roots and balances — not signature authenticity. Real chains solve this
  with asymmetric keys; see the roadmap.
- **Single node.** No networking, fork choice or distributed consensus.
- **Account model, not UTXO.** Balances are computed by replaying history.
- **Fixed difficulty and reward.** No adjustment schedule or halving.
- **Amounts are plain numbers** for readability, not integer minor units.

None of these are accidents to discover later — they are the boundary of what
this project claims to teach.

## Contributing

Issues and pull requests are welcome, especially ones that make the code
clearer for learners. See [CONTRIBUTING.md](CONTRIBUTING.md). For security
notes, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) — learn from it, fork it, build on it.

---

Built by **Mohammad Javad** · Telegram [@Mmd_9946](https://t.me/Mmd_9946)

## Protocol constants

Protocol metadata lives in `src/blockchain_core_lab/constants.py` and is
consumed by the package API, chain defaults, CLI defaults, and serialized
chain metadata. `NETWORK_PROTOCOL_VERSION` is the semantic version of the
educational rules; `PROTOCOL_UPGRADE_FREQUENCY = 7200` documents a two-hour
review cadence, not an automatic network upgrade.
