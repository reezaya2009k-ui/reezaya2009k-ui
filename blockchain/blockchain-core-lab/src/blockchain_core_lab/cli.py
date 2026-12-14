"""Command-line interface.

Typical session::

    python -m blockchain_core_lab wallet --out alice.json
    python -m blockchain_core_lab wallet --out bob.json
    python -m blockchain_core_lab init --file chain.json --difficulty 3
    python -m blockchain_core_lab mine --file chain.json --miner <alice address>
    python -m blockchain_core_lab transfer --file chain.json \
        --wallet alice.json --to <bob address> --amount 12 --note "thanks"
    python -m blockchain_core_lab mine --file chain.json --miner <alice address>
    python -m blockchain_core_lab balance --file chain.json --address <bob address>
    python -m blockchain_core_lab show --file chain.json
    python -m blockchain_core_lab validate --file chain.json

Or just ``python -m blockchain_core_lab demo`` for a self-contained run.
"""

from __future__ import annotations

import argparse
import json
import sys

from .chain import Blockchain, BlockchainError
from .constants import DEFAULT_DIFFICULTY, NETWORK_PROTOCOL_VERSION
from .storage import load_chain, save_chain
from .wallet import Wallet


def _amount(value: str) -> float:
    amount = float(value)
    return int(amount) if amount.is_integer() else amount


def _print_block_summary(chain: Blockchain) -> None:
    for block in chain.blocks:
        print(
            f"#{block.index}  hash={block.hash[:16]}…  "
            f"prev={block.previous_hash[:16]}…  nonce={block.nonce}  "
            f"txs={len(block.transactions)}"
        )
        for tx in block.transactions:
            print(
                f"    {tx.sender[:18]}… -> {tx.recipient[:18]}…  "
                f"{tx.amount}  {tx.note}".rstrip()
            )
    if chain.pending_transactions:
        print(f"pending: {len(chain.pending_transactions)} transaction(s)")


def run_demo(difficulty: int = DEFAULT_DIFFICULTY) -> int:
    alice = Wallet.create()
    bob = Wallet.create()
    print("Blockchain Core Lab — demo")
    print(f"Alice: {alice.address}")
    print(f"Bob:   {bob.address}")

    chain = Blockchain(difficulty=difficulty, genesis_recipient=alice.address)
    print(f"\nGenesis mined (difficulty {difficulty}); Alice starts with "
          f"{chain.get_balance(alice.address)}")

    tx = alice.create_transaction(bob.address, 25, note="first transfer")
    chain.add_transaction(tx)
    print(f"Queued transfer of 25 to Bob (tx {tx.tx_id[:16]}…)")
    print(f"Signature checks out for Alice: {alice.verify(tx)}")

    block = chain.mine_pending_transactions(alice.address)
    print(f"Mined block #{block.index}: {block.hash}")
    print(f"Alice balance: {chain.get_balance(alice.address)} "
          f"(100 genesis - 25 sent + 50 reward)")
    print(f"Bob balance:   {chain.get_balance(bob.address)}")

    ok, errors = chain.validate()
    print(f"Chain valid: {ok}" + ("" if ok else f" — {errors}"))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blockchain-core-lab",
        description="Educational blockchain: blocks, Merkle trees, proof of work.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("demo", help="run a self-contained in-memory demo")
    p.add_argument("--difficulty", type=int, default=DEFAULT_DIFFICULTY)

    p = sub.add_parser("wallet", help="create an educational wallet file")
    p.add_argument("--out", required=True, help="path for the wallet JSON")

    p = sub.add_parser("init", help="create a new chain file with a genesis block")
    p.add_argument("--file", required=True)
    p.add_argument("--difficulty", type=int, default=DEFAULT_DIFFICULTY)
    p.add_argument("--genesis-to", help="address receiving the genesis allocation")
    p.add_argument("--genesis-amount", type=_amount, default=100)

    p = sub.add_parser("mine", help="mine pending transactions into a new block")
    p.add_argument("--file", required=True)
    p.add_argument("--miner", required=True, help="address receiving the reward")

    p = sub.add_parser("transfer", help="sign and queue a transfer")
    p.add_argument("--file", required=True)
    p.add_argument("--wallet", required=True, help="sender wallet JSON")
    p.add_argument("--to", required=True, help="recipient address")
    p.add_argument("--amount", type=_amount, required=True)
    p.add_argument("--note", default="")

    p = sub.add_parser("balance", help="show an address balance")
    p.add_argument("--file", required=True)
    p.add_argument("--address", required=True)

    p = sub.add_parser("show", help="print every block and transaction")
    p.add_argument("--file", required=True)

    p = sub.add_parser("validate", help="re-check the whole chain")
    p.add_argument("--file", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "demo":
            return run_demo(args.difficulty)

        if args.command == "wallet":
            wallet = Wallet.create()
            wallet.save(args.out)
            print(f"Wallet saved to {args.out}")
            print(f"Address: {wallet.address}")
            print("Keep the file private — it contains the signing secret.")
            return 0

        if args.command == "init":
            chain = Blockchain(
                difficulty=args.difficulty,
                genesis_recipient=args.genesis_to,
                genesis_amount=args.genesis_amount,
            )
            save_chain(chain, args.file)
            print(f"Chain created at {args.file} "
                  f"(genesis {chain.latest_block.hash[:16]}…)")
            return 0

        if args.command == "mine":
            chain = load_chain(args.file)
            block = chain.mine_pending_transactions(args.miner)
            save_chain(chain, args.file)
            print(f"Mined block #{block.index}: {block.hash}")
            print(f"Reward {chain.mining_reward} -> {args.miner}")
            return 0

        if args.command == "transfer":
            chain = load_chain(args.file)
            wallet = Wallet.load(args.wallet)
            tx = wallet.create_transaction(args.to, args.amount, note=args.note)
            chain.add_transaction(tx)
            save_chain(chain, args.file)
            print(f"Queued {args.amount} -> {args.to} (tx {tx.tx_id[:16]}…)")
            print("Mine a block to confirm it.")
            return 0

        if args.command == "balance":
            chain = load_chain(args.file)
            print(json.dumps({
                "address": args.address,
                "confirmed": chain.get_balance(args.address),
                "including_pending": chain.get_balance(args.address, include_pending=True),
            }, indent=2))
            return 0

        if args.command == "show":
            _print_block_summary(load_chain(args.file, validate=False))
            return 0

        if args.command == "validate":
            chain = load_chain(args.file, validate=False)
            ok, errors = chain.validate()
            if ok:
                print(f"Chain is valid ({len(chain.blocks)} blocks).")
                return 0
            print("Chain is INVALID:")
            for error in errors:
                print(f"  - {error}")
            return 1

    except (BlockchainError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return 1
    return 0
