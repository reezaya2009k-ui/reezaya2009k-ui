"""Blockchain Core Lab — an educational blockchain in pure Python stdlib."""

from .block import Block
from .chain import Blockchain, BlockchainError
from .merkle import merkle_proof, merkle_root, verify_proof
from .storage import load_chain, save_chain
from .transaction import SYSTEM_SENDER, Transaction
from .wallet import Wallet

__version__ = "0.1.0"

__all__ = [
    "Block",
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
