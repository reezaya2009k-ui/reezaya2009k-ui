"""Educational wallet with HMAC-SHA256 signatures.

.. warning::

    This is a teaching model, **not** real cryptography for money.

    Real blockchains sign with asymmetric keys (ECDSA / Ed25519): anyone can
    verify a signature with the public key, but only the owner can create one.
    HMAC is symmetric — verifying a signature requires the same secret that
    created it. That means this wallet can demonstrate *how signing and
    tamper-detection work*, but it cannot provide public verifiability, and a
    chain built on it must not be trusted with anything of value.

    The limitation is deliberate and documented rather than hidden: swapping
    this module for Ed25519 is the first item on the roadmap.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from .transaction import Transaction, canonical_json


@dataclass
class Wallet:
    """A secret plus the address derived from it."""

    secret: str

    @classmethod
    def create(cls) -> "Wallet":
        return cls(secret=secrets.token_hex(32))

    @property
    def address(self) -> str:
        """Public identifier: first 40 hex chars of SHA-256(secret)."""
        digest = hashlib.sha256(self.secret.encode("utf-8")).hexdigest()
        return "bcl" + digest[:40]

    def sign(self, transaction: Transaction) -> Transaction:
        """Sign a transaction in place and return it.

        The sender must be this wallet's address; signing someone else's
        transaction is refused so mistakes surface immediately.
        """
        if transaction.sender != self.address:
            raise ValueError("transaction sender does not match this wallet's address")
        if not transaction.nonce:
            transaction.nonce = secrets.token_hex(8)
        message = canonical_json(transaction.signing_payload()).encode("utf-8")
        transaction.signature = hmac.new(
            self.secret.encode("utf-8"), message, hashlib.sha256
        ).hexdigest()
        return transaction

    def create_transaction(
        self, recipient: str, amount: float, note: str = "", timestamp: float | None = None
    ) -> Transaction:
        tx = Transaction(
            sender=self.address,
            recipient=recipient,
            amount=amount,
            timestamp=time.time() if timestamp is None else timestamp,
            note=note,
        )
        return self.sign(tx)

    def verify(self, transaction: Transaction) -> bool:
        """Check a signature. Needs the secret — see the module warning."""
        if transaction.sender != self.address or not transaction.signature:
            return False
        message = canonical_json(transaction.signing_payload()).encode("utf-8")
        expected = hmac.new(
            self.secret.encode("utf-8"), message, hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, transaction.signature)

    # -- persistence -----------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "warning": "Educational wallet. The secret below can spend from "
            "this address in the demo chain. Never reuse it anywhere real.",
            "address": self.address,
            "secret": self.secret,
        }

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "Wallet":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        wallet = cls(secret=data["secret"])
        if data.get("address") not in (None, wallet.address):
            raise ValueError("wallet file address does not match its secret")
        return wallet
