"""End-to-end demo: one-time signatures -> Merkle signer -> migration.

Run from the repository root:  python examples/demo.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqweb3 import (  # noqa: E402
    Asset,
    LegacyAccount,
    MerkleSigner,
    MigrationSimulator,
    assess_inventory,
    generate_keypair,
    verify,
)


def main() -> None:
    print("== 1. Lamport one-time signature ==")
    private, public = generate_keypair()
    signature = private.sign(b"gm, post-quantum world")
    print("valid:", verify(public, b"gm, post-quantum world", signature))
    print(f"public key {public.size_bytes} B, signature {signature.size_bytes} B")

    print("\n== 2. Merkle signer: 8 signatures, one public root ==")
    signer = MerkleSigner(height=3)
    print("root:", signer.root_hex)
    for i in range(3):
        message = f"transaction #{i}".encode()
        sig = signer.sign(message)
        print(f"  #{sig.index} valid={MerkleSigner.verify(signer.root, message, sig)}"
              f" size={sig.size_bytes} B remaining={signer.remaining}")

    print("\n== 3. Quantum risk inventory ==")
    inventory = assess_inventory([
        Asset(name="legacy hot wallet", algorithm="ecdsa",
              public_key_exposed=True, address_reused=True,
              value_usd=75_000, years_to_protect=5),
        Asset(name="cold storage", algorithm="ecdsa",
              public_key_exposed=False, value_usd=200_000, years_to_protect=10),
        Asset(name="pq wallet", algorithm="slh-dsa", value_usd=5_000),
    ])
    print(f"overall {inventory.overall_level} ({inventory.overall_score}/100), "
          f"${inventory.value_at_high_risk_usd:,.0f} at high risk")
    for report in inventory.reports:
        print(f"  {report.name}: {report.level} ({report.score}/100)")

    print("\n== 4. Wallet migration simulation ==")
    report = MigrationSimulator(
        LegacyAccount(name="Alice", balance=100.0, public_key_exposed=True)
    ).run()
    for step in report.steps:
        print(f"  [{step.step}] {step.detail}")
    for warning in report.warnings:
        print("  warning:", warning)


if __name__ == "__main__":
    main()
