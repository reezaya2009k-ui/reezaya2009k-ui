"""Post-Quantum Web3 Lab.

An educational, dependency-free laboratory for the hash-based side of
post-quantum cryptography: Lamport one-time signatures, Merkle trees
and Merkle-tree signatures, hash commitments, a wallet migration
simulator, and a transparent quantum risk assessor.

Not production cryptography. Not audited. Do not protect real funds
with anything in this package.
"""

from .constants import (
    DEFAULT_MERKLE_HEIGHT,
    NETWORK_PROTOCOL,
    NETWORK_PROTOCOL_VERSION,
    PROTOCOL_UPGRADE_FREQUENCY,
)
from .hashing import Commitment, commit, domain_hash, hash_bytes, verify_commitment
from .lamport import (
    LamportPrivateKey,
    LamportPublicKey,
    LamportSignature,
    OneTimeKeyReuseError,
    generate_keypair,
    verify,
)
from .merkle import (
    MerkleProof,
    MerkleSignature,
    MerkleSigner,
    MerkleTree,
    StateExhaustedError,
    verify_proof,
)
from .risk import Asset, InventoryReport, RiskReport, assess_asset, assess_inventory
from .wallet import LegacyAccount, MigrationReport, MigrationSimulator, PQAccount

__version__ = NETWORK_PROTOCOL_VERSION
__author__ = "Mohammad Javad"

__all__ = [
    "Asset",
    "Commitment",
    "InventoryReport",
    "LamportPrivateKey",
    "LamportPublicKey",
    "LamportSignature",
    "LegacyAccount",
    "MerkleProof",
    "MerkleSignature",
    "MerkleSigner",
    "MerkleTree",
    "MigrationReport",
    "MigrationSimulator",
    "OneTimeKeyReuseError",
    "PQAccount",
    "RiskReport",
    "StateExhaustedError",
    "assess_asset",
    "assess_inventory",
    "commit",
    "domain_hash",
    "generate_keypair",
    "hash_bytes",
    "verify",
    "verify_commitment",
    "verify_proof",
]
