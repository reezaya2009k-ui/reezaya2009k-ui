"""The chain itself: mempool, mining, balances and validation.

This is a single-node model. There is no networking, no fork choice and no
consensus between machines — it shows the data structures and the rules a
node checks, which is the part worth learning first.
"""

from __future__ import annotations

import math
import time

from .block import GENESIS_PREVIOUS_HASH, Block
from .constants import (
    DEFAULT_DIFFICULTY,
    DEFAULT_GENESIS_AMOUNT,
    DEFAULT_MINING_REWARD,
    NETWORK_PROTOCOL,
    NETWORK_PROTOCOL_VERSION,
)
from .transaction import SYSTEM_SENDER, Transaction


class BlockchainError(ValueError):
    """Raised when a transaction or block breaks the chain's rules."""


class Blockchain:
    def __init__(
        self,
        difficulty: int = DEFAULT_DIFFICULTY,
        mining_reward: float = DEFAULT_MINING_REWARD,
        genesis_recipient: str | None = None,
        genesis_amount: float = DEFAULT_GENESIS_AMOUNT,
        timestamp: float | None = None,
    ) -> None:
        self.difficulty = difficulty
        self.mining_reward = mining_reward
        self.pending_transactions: list[Transaction] = []

        genesis_txs: list[Transaction] = []
        if genesis_recipient is not None and genesis_amount > 0:
            genesis_txs.append(
                Transaction(
                    sender=SYSTEM_SENDER,
                    recipient=genesis_recipient,
                    amount=genesis_amount,
                    timestamp=time.time() if timestamp is None else timestamp,
                    note="genesis allocation",
                )
            )
        genesis = Block(
            index=0,
            transactions=genesis_txs,
            previous_hash=GENESIS_PREVIOUS_HASH,
            timestamp=time.time() if timestamp is None else timestamp,
            difficulty=difficulty,
        ).mine()
        self.blocks: list[Block] = [genesis]

    # -- queries ----------------------------------------------------------

    @property
    def latest_block(self) -> Block:
        return self.blocks[-1]

    def get_balance(self, address: str, include_pending: bool = False) -> float:
        """Confirmed balance; optionally subtract pending outgoing transfers."""
        balance = 0.0
        for block in self.blocks:
            for tx in block.transactions:
                if tx.recipient == address:
                    balance += tx.amount
                if tx.sender == address:
                    balance -= tx.amount
        if include_pending:
            for tx in self.pending_transactions:
                if tx.sender == address:
                    balance -= tx.amount
                if tx.recipient == address:
                    balance += tx.amount
        return int(balance) if float(balance).is_integer() else balance

    def find_transaction(self, tx_id: str) -> tuple[Block, Transaction] | None:
        for block in self.blocks:
            for tx in block.transactions:
                if tx.tx_id == tx_id:
                    return block, tx
        return None

    # -- mempool and mining ----------------------------------------------

    def add_transaction(self, transaction: Transaction) -> str:
        """Validate a transfer and queue it for the next block. Returns tx_id."""
        if transaction.sender == SYSTEM_SENDER:
            raise BlockchainError("SYSTEM transactions are created by the chain only")
        if not transaction.sender or not transaction.recipient:
            raise BlockchainError("sender and recipient are required")
        if transaction.sender == transaction.recipient:
            raise BlockchainError("sender and recipient must differ")
        if not math.isfinite(transaction.amount) or transaction.amount <= 0:
            raise BlockchainError("amount must be a positive number")
        if not transaction.signature:
            raise BlockchainError("transaction is not signed")

        # Confirmed balance minus what this sender already queued: this is
        # what stops the same coins being spent twice inside one block.
        available = self.get_balance(transaction.sender, include_pending=True)
        # Pending incoming transfers should not fund a spend before they are
        # mined, so add those back out of the calculation.
        pending_incoming = sum(
            tx.amount
            for tx in self.pending_transactions
            if tx.recipient == transaction.sender
        )
        if available - pending_incoming < transaction.amount:
            raise BlockchainError(
                f"insufficient balance: {transaction.sender} cannot send "
                f"{transaction.amount}"
            )

        if any(tx.tx_id == transaction.tx_id for tx in self.pending_transactions):
            raise BlockchainError("transaction is already pending")
        if self.find_transaction(transaction.tx_id) is not None:
            raise BlockchainError("transaction is already confirmed")

        self.pending_transactions.append(transaction)
        return transaction.tx_id

    def mine_pending_transactions(
        self, miner_address: str, timestamp: float | None = None
    ) -> Block:
        """Mine the pending pool plus a reward transaction into a new block."""
        if not miner_address:
            raise BlockchainError("miner address is required")
        now = time.time() if timestamp is None else timestamp
        reward = Transaction(
            sender=SYSTEM_SENDER,
            recipient=miner_address,
            amount=self.mining_reward,
            timestamp=now,
            note="mining reward",
        )
        block = Block(
            index=len(self.blocks),
            transactions=[reward, *self.pending_transactions],
            previous_hash=self.latest_block.hash,
            timestamp=now,
            difficulty=self.difficulty,
        ).mine()
        self.blocks.append(block)
        self.pending_transactions = []
        return block

    # -- validation --------------------------------------------------------

    def validate(self) -> tuple[bool, list[str]]:
        """Re-check every rule from genesis to tip.

        Returns ``(True, [])`` for a sound chain, otherwise ``(False, errors)``
        with one human-readable message per problem found. Signature
        authenticity is *not* checked here: HMAC verification needs the
        sender's secret (see ``wallet.py``), so this validates structure,
        hashes, proof of work, Merkle roots and that nobody overspends.
        """
        errors: list[str] = []
        balances: dict[str, float] = {}
        seen_tx_ids: set[str] = set()

        for position, block in enumerate(self.blocks):
            label = f"block {block.index}"
            if block.index != position:
                errors.append(f"{label}: expected index {position}")
            if position == 0:
                if block.previous_hash != GENESIS_PREVIOUS_HASH:
                    errors.append(f"{label}: genesis previous_hash must be all zeros")
            elif block.previous_hash != self.blocks[position - 1].hash:
                errors.append(f"{label}: previous_hash does not match the prior block")

            if block.merkle_root != block.compute_merkle_root():
                errors.append(f"{label}: merkle_root does not match its transactions")
            if block.hash != block.compute_hash():
                errors.append(f"{label}: hash does not match its header")
            if not block.has_valid_proof_of_work():
                errors.append(
                    f"{label}: hash does not meet difficulty {block.difficulty}"
                )

            for tx in block.transactions:
                if tx.tx_id in seen_tx_ids:
                    errors.append(f"{label}: duplicate transaction {tx.tx_id[:12]}…")
                seen_tx_ids.add(tx.tx_id)
                if not math.isfinite(tx.amount) or tx.amount <= 0:
                    errors.append(f"{label}: transaction amount must be positive")
                    continue
                if tx.sender != SYSTEM_SENDER:
                    if balances.get(tx.sender, 0.0) < tx.amount:
                        errors.append(
                            f"{label}: {tx.sender} spends {tx.amount} "
                            f"with balance {balances.get(tx.sender, 0.0)}"
                        )
                    balances[tx.sender] = balances.get(tx.sender, 0.0) - tx.amount
                balances[tx.recipient] = balances.get(tx.recipient, 0.0) + tx.amount

        return (not errors, errors)

    def is_valid(self) -> bool:
        return self.validate()[0]

    # -- serialization ------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "protocol": NETWORK_PROTOCOL,
            "protocol_version": NETWORK_PROTOCOL_VERSION,
            "difficulty": self.difficulty,
            "mining_reward": self.mining_reward,
            "blocks": [block.to_dict() for block in self.blocks],
            "pending_transactions": [tx.to_dict() for tx in self.pending_transactions],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Blockchain":
        chain = cls.__new__(cls)
        chain.difficulty = data["difficulty"]
        chain.mining_reward = data["mining_reward"]
        chain.blocks = [Block.from_dict(block) for block in data["blocks"]]
        chain.pending_transactions = [
            Transaction.from_dict(tx) for tx in data.get("pending_transactions", [])
        ]
        if not chain.blocks:
            raise BlockchainError("chain data contains no blocks")
        return chain
