"""Command-line interface for the Post-Quantum Web3 Lab.

Examples
--------
    python -m pqweb3 demo
    python -m pqweb3 lamport-keygen --out keys.json
    python -m pqweb3 lamport-sign --key keys.json --message "hello" --out sig.json
    python -m pqweb3 lamport-verify --key keys.json --message "hello" --sig sig.json
    python -m pqweb3 merkle --leaves alice,bob,carol,dave --index 2
    python -m pqweb3 commit --value "my new pq root"
    python -m pqweb3 risk --algorithm ecdsa --exposed --value-usd 50000 --years 5
    python -m pqweb3 migrate --name Alice --balance 100 --amount 100
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .constants import DEFAULT_MERKLE_HEIGHT, NETWORK_PROTOCOL, NETWORK_PROTOCOL_VERSION
from .hashing import commit, verify_commitment
from .lamport import (
    LamportPrivateKey,
    LamportPublicKey,
    LamportSignature,
    OneTimeKeyReuseError,
    generate_keypair,
    verify,
)
from .merkle import MerkleSigner, MerkleTree, verify_proof
from .risk import Asset, assess_asset, assess_inventory
from .wallet import LegacyAccount, MigrationSimulator

BANNER = "Post-Quantum Web3 Lab -- educational, not for real funds"


def _print_json(data: dict) -> None:
    print(json.dumps(data, indent=2))


def cmd_demo(_args: argparse.Namespace) -> int:
    print(BANNER)
    print()
    private, public = generate_keypair()
    message = b"transfer 10 coins to pq1..."
    signature = private.sign(message)
    print(f"Lamport one-time signature : {'VALID' if verify(public, message, signature) else 'INVALID'}")
    print(f"  public key {public.size_bytes} B, signature {signature.size_bytes} B")
    try:
        private.sign(b"a second message")
    except OneTimeKeyReuseError:
        print("  second signature with same key: refused, as it must be")

    signer = MerkleSigner(height=DEFAULT_MERKLE_HEIGHT)
    for i in range(3):
        msg = f"transaction #{i}".encode()
        sig = signer.sign(msg)
        ok = MerkleSigner.verify(signer.root, msg, sig)
        print(f"Merkle signature #{sig.index}          : {'VALID' if ok else 'INVALID'} "
              f"({sig.size_bytes} B, {signer.remaining} left)")
    print(f"  Merkle root (public key): {signer.root_hex}")

    report = MigrationSimulator(
        LegacyAccount(name="Alice", balance=100.0, public_key_exposed=True)
    ).run()
    print(f"\nMigration: {report.amount_moved} moved "
          f"{report.legacy_address[:18]}... -> {report.pq_address[:18]}...")
    print(f"  legacy risk before: {report.risk_before.level} "
          f"({report.risk_before.score}/100), commitment verified: "
          f"{report.commitment_verified}, PQ signature verified: "
          f"{report.acceptance_signature_verified}")
    for warning in report.warnings:
        print(f"  warning: {warning}")
    return 0


def cmd_lamport_keygen(args: argparse.Namespace) -> int:
    private, public = generate_keypair()
    payload = {"private": private.to_dict(), "public": public.to_dict()}
    Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"wrote {args.out} -- contains a SECRET private key, guard it")
    print(f"public key fingerprint: {public.fingerprint}")
    print(f"sizes: private {private.size_bytes} B, public {public.size_bytes} B")
    print("remember: this key can sign exactly ONE message")
    return 0


def _load_key_file(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_lamport_sign(args: argparse.Namespace) -> int:
    payload = _load_key_file(args.key)
    private = LamportPrivateKey.from_dict(payload["private"])
    try:
        signature = private.sign(args.message.encode())
    except OneTimeKeyReuseError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    # Persist the spent flag *before* handing out the signature, so the
    # key file can never be used to sign a second message.
    payload["private"] = private.to_dict()
    Path(args.key).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    Path(args.out).write_text(json.dumps(signature.to_dict(), indent=2), encoding="utf-8")
    print(f"signed; signature written to {args.out} ({signature.size_bytes} B)")
    print("key file updated: this key is now spent")
    return 0


def cmd_lamport_verify(args: argparse.Namespace) -> int:
    payload = _load_key_file(args.key)
    public = LamportPublicKey.from_dict(payload["public"])
    signature = LamportSignature.from_dict(_load_key_file(args.sig))
    ok = verify(public, args.message.encode(), signature)
    print("VALID" if ok else "INVALID")
    return 0 if ok else 1


def cmd_merkle(args: argparse.Namespace) -> int:
    leaves = [leaf.encode() for leaf in args.leaves.split(",") if leaf != ""]
    tree = MerkleTree(leaves)
    proof = tree.proof(args.index)
    ok = verify_proof(tree.root, leaves[args.index], proof)
    if args.json:
        _print_json({
            "root": tree.root_hex,
            "leaf_count": tree.leaf_count,
            "index": args.index,
            "proof": proof.to_dict(),
            "verified": ok,
        })
    else:
        print(f"leaves: {tree.leaf_count}, root: {tree.root_hex}")
        print(f"proof for leaf {args.index}: {len(proof.path)} sibling hashes")
        for sibling, side in proof.path:
            print(f"  sibling on the {side}: {sibling}")
        print("verified:", ok)
    return 0 if ok else 1


def cmd_commit(args: argparse.Namespace) -> int:
    result = commit(args.value.encode())
    _print_json({
        "commitment": result.commitment,
        "salt": result.salt,
        "note": "publish the commitment; keep the salt secret until reveal",
    })
    return 0


def cmd_verify_commit(args: argparse.Namespace) -> int:
    ok = verify_commitment(args.value.encode(), args.salt, args.commitment)
    print("VALID" if ok else "INVALID")
    return 0 if ok else 1


def cmd_risk(args: argparse.Namespace) -> int:
    report = assess_asset(Asset(
        name=args.name,
        algorithm=args.algorithm,
        key_bits=args.key_bits,
        public_key_exposed=args.exposed,
        address_reused=args.reused,
        value_usd=args.value_usd,
        years_to_protect=args.years,
        can_rotate=not args.cannot_rotate,
    ))
    if args.json:
        _print_json(report.to_dict())
    else:
        print(f"{report.name}: {report.level.upper()} ({report.score}/100), "
              f"threat: {report.quantum_threat}")
        for factor in report.factors:
            print(f"  - {factor}")
        for recommendation in report.recommendations:
            print(f"  -> {recommendation}")
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.file).read_text(encoding="utf-8"))
    assets = [Asset(**entry) for entry in raw]
    report = assess_inventory(assets)
    if args.json:
        _print_json(report.to_dict())
    else:
        print(f"overall: {report.overall_level.upper()} ({report.overall_score}/100)")
        print(f"value at high risk: ${report.value_at_high_risk_usd:,.0f} "
              f"of ${report.total_value_usd:,.0f}")
        for entry in report.reports:
            print(f"  {entry.name}: {entry.level} ({entry.score}/100) [{entry.algorithm}]")
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    simulator = MigrationSimulator(
        LegacyAccount(
            name=args.name,
            balance=args.balance,
            public_key_exposed=not args.unexposed,
            address_reused=args.reused,
        ),
        pq_height=args.height,
    )
    try:
        report = simulator.run(amount=args.amount)
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(report.to_dict())
    else:
        print(f"migration for {report.owner}")
        print(f"  legacy : {report.legacy_address}")
        print(f"  pq     : {report.pq_address}")
        print(f"  root   : {report.pq_public_key_root}")
        print(f"  moved  : {report.amount_moved} "
              f"(legacy left {report.legacy_balance_after}, pq now {report.pq_balance_after})")
        print(f"  legacy risk before: {report.risk_before.level} "
              f"({report.risk_before.score}/100)")
        for step in report.steps:
            print(f"  [{step.step}] {step.detail}")
        for warning in report.warnings:
            print(f"  warning: {warning}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqweb3", description=BANNER)
    parser.add_argument("--version", action="version", version=f"%(prog)s {NETWORK_PROTOCOL_VERSION} — {NETWORK_PROTOCOL}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="run the full guided demo").set_defaults(func=cmd_demo)

    p = sub.add_parser("lamport-keygen", help="generate a one-time Lamport keypair")
    p.add_argument("--out", default="lamport-keys.json")
    p.set_defaults(func=cmd_lamport_keygen)

    p = sub.add_parser("lamport-sign", help="sign once; the key file is marked spent")
    p.add_argument("--key", required=True)
    p.add_argument("--message", required=True)
    p.add_argument("--out", default="lamport-sig.json")
    p.set_defaults(func=cmd_lamport_sign)

    p = sub.add_parser("lamport-verify", help="verify a Lamport signature")
    p.add_argument("--key", required=True)
    p.add_argument("--message", required=True)
    p.add_argument("--sig", required=True)
    p.set_defaults(func=cmd_lamport_verify)

    p = sub.add_parser("merkle", help="build a Merkle tree and prove one leaf")
    p.add_argument("--leaves", required=True, help="comma-separated leaf values")
    p.add_argument("--index", type=int, default=0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_merkle)

    p = sub.add_parser("commit", help="create a hash commitment")
    p.add_argument("--value", required=True)
    p.set_defaults(func=cmd_commit)

    p = sub.add_parser("verify-commit", help="verify a commitment reveal")
    p.add_argument("--value", required=True)
    p.add_argument("--salt", required=True)
    p.add_argument("--commitment", required=True)
    p.set_defaults(func=cmd_verify_commit)

    p = sub.add_parser("risk", help="assess quantum risk for one asset")
    p.add_argument("--name", default="wallet")
    p.add_argument("--algorithm", default="ecdsa")
    p.add_argument("--key-bits", type=int, default=256)
    p.add_argument("--exposed", action="store_true", help="public key already public")
    p.add_argument("--reused", action="store_true", help="address reused")
    p.add_argument("--value-usd", type=float, default=0.0)
    p.add_argument("--years", type=float, default=1.0)
    p.add_argument("--cannot-rotate", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_risk)

    p = sub.add_parser("inventory", help="assess a JSON list of assets")
    p.add_argument("--file", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_inventory)

    p = sub.add_parser("migrate", help="simulate a legacy -> post-quantum migration")
    p.add_argument("--name", default="Alice")
    p.add_argument("--balance", type=float, default=100.0)
    p.add_argument("--amount", type=float, default=None)
    p.add_argument("--height", type=int, default=DEFAULT_MERKLE_HEIGHT, help="Merkle height (2^height signatures)")
    p.add_argument("--unexposed", action="store_true", help="legacy public key not yet exposed")
    p.add_argument("--reused", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_migrate)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
