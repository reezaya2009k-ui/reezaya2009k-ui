"""Transactions.

A transaction moves ``amount`` units from ``sender`` to ``recipient``.
The special sender ``"SYSTEM"`` mints new units and is used only for the
genesis allocation and mining rewards — normal transfers can never use it
through the public API (see :meth:`Blockchain.add_transaction`).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field

SYSTEM_SENDER = "SYSTEM"


def canonical_json(data: dict) -> str:
    """Serialize a dict deterministically so hashes are stable."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass
class Transaction:
    sender: str
    recipient: str
    amount: float
    timestamp: float = field(default_factory=time.time)
    note: str = ""
    nonce: str = ""
    signature: str = ""

    def signing_payload(self) -> dict:
        """The fields covered by the wallet signature (everything but it)."""
        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "timestamp": self.timestamp,
            "note": self.note,
            "nonce": self.nonce,
        }

    @property
    def tx_id(self) -> str:
        """Content hash of the transaction, including its signature."""
        payload = dict(self.signing_payload(), signature=self.signature)
        return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return dict(self.signing_payload(), signature=self.signature, tx_id=self.tx_id)

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        return cls(
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            timestamp=data["timestamp"],
            note=data.get("note", ""),
            nonce=data.get("nonce", ""),
            signature=data.get("signature", ""),
        )
