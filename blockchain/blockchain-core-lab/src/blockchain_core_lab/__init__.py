"""Blockchain Core Lab — an educational blockchain in pure Python stdlib."""

from .block import Block
from .constants import (
    DEFAULT_DIFFICULTY,
    DEFAULT_GENESIS_AMOUNT,
    DEFAULT_MINING_REWARD,
    NETWORK_PROTOCOL,
    NETWORK_PROTOCOL_VERSION,
    PROTOCOL_UPGRADE_FREQUENCY,
)
from .chain import Blockchain, BlockchainError
from .merkle import merkle_proof, merkle_root, verify_proof
from .storage import load_chain, save_chain
from .transaction import SYSTEM_SENDER, Transaction
from .wallet import Wallet

__version__ = NETWORK_PROTOCOL_VERSION

__all__ = [
    "Block",
    "DEFAULT_DIFFICULTY",
    "DEFAULT_GENESIS_AMOUNT",
    "DEFAULT_MINING_REWARD",
    "NETWORK_PROTOCOL",
    "NETWORK_PROTOCOL_VERSION",
    "PROTOCOL_UPGRADE_FREQUENCY",
    "Blockchain",
    "BlockchainError",
    "SYSTEM_SENDER",
    "Transaction",
    "Wallet",
    "__version__",
    "load_chain",
    "merkle_proof",
    "merkle_root",
    "save_chain",
    "verify_proof",
]
