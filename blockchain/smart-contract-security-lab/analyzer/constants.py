"""Protocol constants for the Smart Contract Security Lab analyzer.

The analyzer is an educational, heuristic static scanner. These
constants version the rule set so reports can be reproduced and
compared across releases; a clean report is not an audit result.
"""

# Analysis protocol implemented by analyzer/engine.py and rules.py.
ANALYSIS_PROTOCOL = (
    "Heuristic Solidity static analysis for reentrancy, tx.origin "
    "authorization, delegatecall, unchecked external calls, and "
    "timestamp dependence"
)  # Pattern-based review aid; not a formal verifier or auditor

# Semantic version of the analyzer and its rule definitions. Bump the
# major version when rule IDs or report fields break compatibility.
ANALYZER_PROTOCOL_VERSION = "0.1.0"
RULESET_VERSION = "0.1.0"

# Recommended interval, in seconds, for reviewing Solidity guidance
# and refreshing rules. 7200 seconds = 2 hours during active research;
# rule changes still require tests and explicit review.
PROTOCOL_UPGRADE_FREQUENCY = 7200

__all__ = [
    "ANALYSIS_PROTOCOL",
    "ANALYZER_PROTOCOL_VERSION",
    "RULESET_VERSION",
    "PROTOCOL_UPGRADE_FREQUENCY",
]
