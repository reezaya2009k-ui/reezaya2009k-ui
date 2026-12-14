"""Rule catalogue for the educational static analyzer.

The analyzer is intentionally a small, readable, heuristic scanner built on
the Python standard library only. It is a teaching tool: it recognises the
five classic Solidity anti-patterns below and explains them. It is not a
substitute for a professional audit, a compiler, or tools such as Slither.
"""

from __future__ import annotations

from .models import Rule

RULES: dict[str, Rule] = {
    "SCS001": Rule(
        rule_id="SCS001",
        title="Reentrancy risk: external call before state update",
        severity="high",
        category="reentrancy",
        description=(
            "An external call is made before a state variable is updated, and "
            "the function has no reentrancy guard. A malicious receiver can "
            "re-enter the function while the old state is still in effect "
            "(for example, withdraw the same balance repeatedly)."
        ),
        recommendation=(
            "Follow checks-effects-interactions: update all state before the "
            "external call, and add a reentrancy guard (mutex) on functions "
            "that move value."
        ),
    ),
    "SCS002": Rule(
        rule_id="SCS002",
        title="Authorization with tx.origin",
        severity="high",
        category="access-control",
        description=(
            "tx.origin is the externally owned account that started the "
            "transaction, not the immediate caller. Using it for authorization "
            "lets a malicious contract trick an authorized user into calling "
            "it, and the check still passes (phishing-style attack)."
        ),
        recommendation="Authorize with msg.sender, never with tx.origin.",
    ),
    "SCS003": Rule(
        rule_id="SCS003",
        title="Use of delegatecall",
        severity="high",
        category="delegatecall",
        description=(
            "delegatecall runs another contract's code in this contract's "
            "storage context. If the target address or calldata can be "
            "influenced by an attacker, they can overwrite storage, including "
            "the owner slot, and take over the contract."
        ),
        recommendation=(
            "Avoid delegatecall unless the target is immutable and fully "
            "trusted, the storage layout is carefully managed, and the call "
            "is restricted to a trusted role. Prefer plain calls or libraries "
            "with a fixed, audited implementation."
        ),
    ),
    "SCS004": Rule(
        rule_id="SCS004",
        title="Unchecked low-level call return value",
        severity="medium",
        category="unchecked-call",
        description=(
            "Low-level calls (.call, .send) do not revert on failure; they "
            "return false. Ignoring the return value means the contract "
            "continues as if a payment succeeded when it did not, which "
            "breaks accounting and can lock or double-count funds."
        ),
        recommendation=(
            "Capture the success flag and require it: "
            "(bool ok, ) = target.call{value: amount}(\"\"); require(ok, \"...\");"
        ),
    ),
    "SCS005": Rule(
        rule_id="SCS005",
        title="Timestamp dependence",
        severity="medium",
        category="timestamp",
        description=(
            "block.timestamp is set by the block producer within a tolerance "
            "window. Using it for randomness, exact-equality checks, or "
            "short-window decisions lets a producer bias the outcome. "
            "Long-window deadlines are lower risk and are reported at info "
            "level for review."
        ),
        recommendation=(
            "Never derive randomness from block.timestamp. For deadlines, "
            "use generous windows and >= / <= comparisons instead of exact "
            "equality; consider block numbers or a verifiable randomness "
            "source where fairness matters."
        ),
    ),
}
