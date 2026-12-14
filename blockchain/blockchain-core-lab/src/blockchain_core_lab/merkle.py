"""Merkle tree helpers.

The tree is built over transaction IDs (which are already SHA-256 hashes).
Leaves are paired left-to-right; when a level has an odd number of nodes the
last node is duplicated, which is the same convention Bitcoin uses.
"""

from __future__ import annotations

import hashlib


def _hash_pair(left: str, right: str) -> str:
    return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def merkle_root(leaf_hashes: list[str]) -> str:
    """Return the Merkle root for a list of hex-encoded leaf hashes.

    An empty block gets the SHA-256 of the empty string as its root, so the
    value is always a well-defined 64-character hex digest.
    """
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    level = list(leaf_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(leaf_hashes: list[str], index: int) -> list[tuple[str, str]]:
    """Return an inclusion proof for the leaf at ``index``.

    Each step is ``(sibling_hash, side)`` where ``side`` is ``"left"`` or
    ``"right"`` — the side the sibling sits on. Feed the result to
    :func:`verify_proof` together with the leaf and the expected root.
    """
    if not 0 <= index < len(leaf_hashes):
        raise IndexError("leaf index out of range")

    proof: list[tuple[str, str]] = []
    level = list(leaf_hashes)
    position = index
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if position % 2 == 0:
            proof.append((level[position + 1], "right"))
        else:
            proof.append((level[position - 1], "left"))
        level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        position //= 2
    return proof


def verify_proof(leaf_hash: str, proof: list[tuple[str, str]], expected_root: str) -> bool:
    """Check that ``leaf_hash`` belongs to the tree with ``expected_root``."""
    current = leaf_hash
    for sibling, side in proof:
        if side == "left":
            current = _hash_pair(sibling, current)
        elif side == "right":
            current = _hash_pair(current, sibling)
        else:
            return False
    return current == expected_root
