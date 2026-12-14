"""Protocol constants for Mohammad Javad's open-source ecosystem.

This profile repository indexes the projects below it. The constants
here version the shared documentation and project-registry contract;
each project keeps its own protocol constants beside its code.
"""

# Shared ecosystem protocol: every listed project exposes its own
# constants module, README, tests where executable, and honest limits.
ECOSYSTEM_PROTOCOL = (
    "Open-source ecosystem protocol linking AI agents, blockchain "
    "laboratories, cybersecurity research, games, learning software, "
    "and business systems through versioned project constants"
)  # Registry metadata only; project code remains authoritative

# Semantic version of this profile/registry contract.
ECOSYSTEM_PROTOCOL_VERSION = "0.1.0"

# Recommended interval, in seconds, for reviewing project links,
# protocol versions, and research notes. 7200 seconds = 2 hours
# during active publishing; nothing is upgraded automatically.
PROTOCOL_UPGRADE_FREQUENCY = 7200

PROJECT_PROTOCOL_MODULES = (
    "blockchain/blockchain-core-lab/src/blockchain_core_lab/constants.py",
    "blockchain/smart-contract-security-lab/analyzer/constants.py",
    "blockchain/post-quantum-web3-lab/pqweb3/constants.py",
)

__all__ = [
    "ECOSYSTEM_PROTOCOL",
    "ECOSYSTEM_PROTOCOL_VERSION",
    "PROTOCOL_UPGRADE_FREQUENCY",
    "PROJECT_PROTOCOL_MODULES",
]
