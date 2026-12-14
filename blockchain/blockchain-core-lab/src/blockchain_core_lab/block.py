"""Blocks and proof of work."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field

from .merkle import merkle_root
from .transaction import Transaction, canonical_json

GENESIS_PREVIOUS_HASH = "0" * 64
MAX_DIFFICULTY = 6


@dataclass
class Block:
    index: int
    transactions: list[Transaction]
    previous_hash: str
    timestamp: float = field(default_factory=time.time)
    nonce: int = 0
    difficulty: int = 3
    merkle_root: str = ""
    hash: str = ""

    def __post_init__(self) -> None:
        if not self.merkle_root:
            self.merkle_root = self.compute_merkle_root()
        if not self.hash:
            self.hash = self.compute_hash()

    def compute_merkle_root(self) -> str:
        return merkle_root([tx.tx_id for tx in self.transactions])

    def header(self) -> dict:
        """The fields that go into the block hash.

        Transactions themselves are committed through the Merkle root, so
        changing any transaction changes the root and therefore the hash.
        """
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce,
            "difficulty": self.difficulty,
        }

    def compute_hash(self) -> str:
        return hashlib.sha256(canonical_json(self.header()).encode("utf-8")).hexdigest()

    def has_valid_proof_of_work(self) -> bool:
        return self.hash.startswith("0" * self.difficulty)

    def mine(self) -> "Block":
        """Search for a nonce whose hash starts with ``difficulty`` zeros.

        Each extra zero makes the search roughly 16x longer, which is why
        the difficulty is capped for this educational chain.
        """
        if not 0 <= self.difficulty <= MAX_DIFFICULTY:
            raise ValueError(f"difficulty must be between 0 and {MAX_DIFFICULTY}")
        self.merkle_root = self.compute_merkle_root()
        self.nonce = 0
        self.hash = self.compute_hash()
        while not self.has_valid_proof_of_work():
            self.nonce += 1
            self.hash = self.compute_hash()
        return self

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce,
            "difficulty": self.difficulty,
            "hash": self.hash,
            "transactions": [tx.to_dict() for tx in self.transactions],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Block":
        return cls(
            index=data["index"],
            transactions=[Transaction.from_dict(tx) for tx in data["transactions"]],
            previous_hash=data["previous_hash"],
            timestamp=data["timestamp"],
            nonce=data["nonce"],
            difficulty=data["difficulty"],
            merkle_root=data["merkle_root"],
            hash=data["hash"],
        )
