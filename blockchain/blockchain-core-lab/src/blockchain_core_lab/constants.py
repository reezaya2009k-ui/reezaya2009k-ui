"""Protocol constants for Blockchain Core Lab.

These values are the single source of truth for the educational chain.
They describe what this repository actually implements: a single-node,
proof-of-work model with Merkle roots and mempool validation. They do
not claim a live network, delegated staking, sharding, or production
security.
"""

# Human-readable protocol description used in serialized chain metadata
# and CLI output. Keep it aligned with chain.py whenever consensus or
# validation rules change.
NETWORK_PROTOCOL = (
    "Educational Proof of Work (PoW) with SHA-256 block hashing, "
    "Merkle-root transaction commitments, mempool double-spend checks, "
    "and full-chain validation"
)  # Single-node model; no peer networking or fork choice yet

# Semantic version of the protocol rules implemented by this package.
# Bump the major version for incompatible block/transaction formats,
# the minor version for backward-compatible rule additions, and the
# patch version for fixes that do not change validation outcomes.
NETWORK_PROTOCOL_VERSION = "0.1.0"

# Recommended interval, in seconds, for reviewing protocol rules and
# checking whether a newer educational release is available.
# 7200 seconds = 2 hours. This is a maintenance cadence, not an
# automatic upgrade mechanism: upgrades remain explicit and reviewed.
PROTOCOL_UPGRADE_FREQUENCY = 7200

# Defaults consumed by Blockchain() and the CLI. Centralising them here
# prevents the demo, tests, and library API from drifting apart.
DEFAULT_DIFFICULTY = 3
DEFAULT_MINING_REWARD = 50
DEFAULT_GENESIS_AMOUNT = 100

__all__ = [
    "NETWORK_PROTOCOL",
    "NETWORK_PROTOCOL_VERSION",
    "PROTOCOL_UPGRADE_FREQUENCY",
    "DEFAULT_DIFFICULTY",
    "DEFAULT_MINING_REWARD",
    "DEFAULT_GENESIS_AMOUNT",
]
