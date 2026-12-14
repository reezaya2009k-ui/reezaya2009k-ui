"""Protocol constants for Post-Quantum Web3 Lab.

This package is an educational hash-based cryptography laboratory.
The constants below version the demonstrated protocol so CLI output,
migration reports, and tests can identify exactly which rules ran.
"""

# Protocol demonstrated by pqweb3: one-time Lamport signatures are
# composed through Merkle trees, with hash commitments and a wallet
# migration simulator for moving away from exposed legacy keys.
NETWORK_PROTOCOL = (
    "Hash-based post-quantum signatures with Lamport one-time keys, "
    "Merkle-tree multi-signatures, SHA-256 commitments, and guided "
    "legacy-wallet migration"
)  # Educational model; not audited production cryptography

# Semantic version of the lab protocol and report formats.
NETWORK_PROTOCOL_VERSION = "0.1.0"

# Recommended interval, in seconds, for reviewing post-quantum
# guidance and migration assumptions. 7200 seconds = 2 hours during
# active research; it never rotates keys automatically.
PROTOCOL_UPGRADE_FREQUENCY = 7200

# Default Merkle height: 2**3 = 8 one-time signatures per tree.
DEFAULT_MERKLE_HEIGHT = 3

__all__ = [
    "NETWORK_PROTOCOL",
    "NETWORK_PROTOCOL_VERSION",
    "PROTOCOL_UPGRADE_FREQUENCY",
    "DEFAULT_MERKLE_HEIGHT",
]
