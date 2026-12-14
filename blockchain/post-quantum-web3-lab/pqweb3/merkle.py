"""Merkle trees and a Merkle-tree signature scheme (MSS).

A Merkle tree hashes a list of leaves pairwise up to a single root.
Anyone who trusts the root can verify that one leaf belongs to the tree
with a proof of ``log2(n)`` sibling hashes, without seeing the rest.

Applied to signatures, this turns many one-time Lamport keys into one
many-time key: the root is the public key, each leaf is one Lamport
public key, and a signature carries the Lamport signature, that leaf's
public key, and the authentication path to the root. This is the core
idea behind XMSS and LMS. The differences that matter in production --
WOTS+ instead of raw Lamport, hypertrees, standardised parameters,
side-channel hardening -- are exactly what this lab leaves out, on
purpose and on the record.

State warning: a Merkle signer is *stateful*. It must remember which
leaf index it used last, forever, across backups and restores. Restoring
an old state file reuses one-time keys and breaks security. The
``next_index`` counter is part of the secret state, not bookkeeping.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from .hashing import domain_hash
from .lamport import (
    LamportPrivateKey,
    LamportPublicKey,
    LamportSignature,
    generate_keypair,
    verify as lamport_verify,
)


def leaf_hash(data: bytes) -> bytes:
    return domain_hash("pqweb3/merkle-leaf/v1", data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return domain_hash("pqweb3/merkle-node/v1", left, right)


@dataclass(frozen=True)
class MerkleProof:
    """Authentication path for one leaf: (sibling hash, sibling side)."""

    index: int
    leaf_count: int
    path: tuple[tuple[str, str], ...]  # (sibling hex, "left" | "right")

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "leaf_count": self.leaf_count,
            "path": [{"sibling": s, "side": side} for s, side in self.path],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "MerkleProof":
        return cls(
            index=int(data["index"]),
            leaf_count=int(data["leaf_count"]),
            path=tuple((step["sibling"], step["side"]) for step in data["path"]),
        )


class MerkleTree:
    """A binary Merkle tree over raw leaf data.

    Odd levels duplicate their last node before pairing. That choice is
    simple and deterministic; it is documented here because different
    trees make different choices and proofs are not interchangeable.
    """

    def __init__(self, leaves: list[bytes]):
        if not leaves:
            raise ValueError("a Merkle tree needs at least one leaf")
        self.leaf_hashes = [leaf_hash(leaf) for leaf in leaves]
        self.levels: list[list[bytes]] = [list(self.leaf_hashes)]
        while len(self.levels[-1]) > 1:
            level = self.levels[-1]
            if len(level) % 2 == 1:
                level = level + [level[-1]]
            self.levels.append(
                [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
            )

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    @property
    def root_hex(self) -> str:
        return self.root.hex()

    @property
    def leaf_count(self) -> int:
        return len(self.leaf_hashes)

    def proof(self, index: int) -> MerkleProof:
        if not 0 <= index < self.leaf_count:
            raise IndexError(f"leaf index {index} out of range 0..{self.leaf_count - 1}")
        path: list[tuple[str, str]] = []
        position = index
        for level in self.levels[:-1]:
            padded = level + [level[-1]] if len(level) % 2 == 1 else level
            if position % 2 == 0:
                path.append((padded[position + 1].hex(), "right"))
            else:
                path.append((padded[position - 1].hex(), "left"))
            position //= 2
        return MerkleProof(index=index, leaf_count=self.leaf_count, path=tuple(path))


def verify_proof(root: bytes, leaf_data: bytes, proof: MerkleProof) -> bool:
    """Recompute the root from one leaf and its path; compare."""
    current = leaf_hash(leaf_data)
    for sibling_hex, side in proof.path:
        try:
            sibling = bytes.fromhex(sibling_hex)
        except ValueError:
            return False
        if side == "left":
            current = node_hash(sibling, current)
        elif side == "right":
            current = node_hash(current, sibling)
        else:
            return False
    return current == root


class StateExhaustedError(RuntimeError):
    """Raised when every one-time key in a Merkle signer has been used."""


@dataclass
class MerkleSignature:
    index: int
    lamport_signature: LamportSignature
    lamport_public_key: LamportPublicKey
    proof: MerkleProof

    @property
    def size_bytes(self) -> int:
        # signature + revealed public key + authentication path
        return (
            self.lamport_signature.size_bytes
            + self.lamport_public_key.size_bytes
            + len(self.proof.path) * 32
        )

    def to_dict(self) -> dict:
        return {
            "type": "merkle-signature",
            "index": self.index,
            "lamport_signature": self.lamport_signature.to_dict(),
            "lamport_public_key": self.lamport_public_key.to_dict(),
            "proof": self.proof.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "MerkleSignature":
        return cls(
            index=int(data["index"]),
            lamport_signature=LamportSignature.from_dict(data["lamport_signature"]),
            lamport_public_key=LamportPublicKey.from_dict(data["lamport_public_key"]),
            proof=MerkleProof.from_dict(data["proof"]),
        )


class MerkleSigner:
    """Many-time hash-based signer: ``2**height`` Lamport keys, one root.

    The root is the public key. Height 3 gives 8 signatures; height 10
    gives 1,024 and takes noticeably longer to generate because every
    Lamport keypair is expanded up front. Real schemes derive keys on
    demand from a seed; keeping them all in memory is another deliberate
    simplification of this lab.
    """

    def __init__(self, height: int = 3, seed: bytes | None = None):
        if not 1 <= height <= 10:
            raise ValueError("height must be between 1 and 10 in this lab")
        self.height = height
        self.capacity = 2 ** height
        master = seed if seed is not None else secrets.token_bytes(32)
        if len(master) < 16:
            raise ValueError("seed must be at least 16 bytes")
        self._private_keys: list[LamportPrivateKey] = []
        self._public_keys: list[LamportPublicKey] = []
        for i in range(self.capacity):
            child_seed = domain_hash(
                "pqweb3/merkle-child-seed/v1", master, i.to_bytes(4, "big")
            )
            private, public = generate_keypair(seed=child_seed)
            self._private_keys.append(private)
            self._public_keys.append(public)
        self._tree = MerkleTree(
            [bytes.fromhex(public.fingerprint) for public in self._public_keys]
        )
        self.next_index = 0

    @property
    def root(self) -> bytes:
        return self._tree.root

    @property
    def root_hex(self) -> str:
        return self._tree.root_hex

    @property
    def remaining(self) -> int:
        return self.capacity - self.next_index

    def sign(self, message: bytes) -> MerkleSignature:
        if self.next_index >= self.capacity:
            raise StateExhaustedError(
                f"all {self.capacity} one-time keys are spent; "
                "generate a new signer and migrate to its root"
            )
        index = self.next_index
        # Advance the counter before signing: a crash must waste a key,
        # never reuse one.
        self.next_index += 1
        signature = self._private_keys[index].sign(message)
        return MerkleSignature(
            index=index,
            lamport_signature=signature,
            lamport_public_key=self._public_keys[index],
            proof=self._tree.proof(index),
        )

    @staticmethod
    def verify(root: bytes, message: bytes, signature: MerkleSignature) -> bool:
        """Verify against the root alone -- no signer state needed."""
        if signature.index != signature.proof.index:
            return False
        if not lamport_verify(
            signature.lamport_public_key, message, signature.lamport_signature
        ):
            return False
        leaf = bytes.fromhex(signature.lamport_public_key.fingerprint)
        return verify_proof(root, leaf, signature.proof)

    def to_state_dict(self) -> dict:
        """Serialise secret state. Restoring an old copy reuses keys."""
        return {
            "type": "merkle-signer-state",
            "warning": "SECRET STATE: never restore an older copy of this file",
            "height": self.height,
            "next_index": self.next_index,
            "private_keys": [key.to_dict() for key in self._private_keys],
        }

    @classmethod
    def from_state_dict(cls, data: dict) -> "MerkleSigner":
        signer = cls.__new__(cls)
        signer.height = int(data["height"])
        signer.capacity = 2 ** signer.height
        signer._private_keys = [
            LamportPrivateKey.from_dict(k) for k in data["private_keys"]
        ]
        if len(signer._private_keys) != signer.capacity:
            raise ValueError("state file key count does not match its height")
        signer._public_keys = [k.public_key() for k in signer._private_keys]
        signer._tree = MerkleTree(
            [bytes.fromhex(p.fingerprint) for p in signer._public_keys]
        )
        signer.next_index = int(data["next_index"])
        # Cross-check the counter against the spent flags. If they disagree,
        # the state was tampered with or rolled back; refuse to sign.
        spent = sum(1 for k in signer._private_keys if k.used)
        if spent != signer.next_index:
            raise ValueError(
                f"inconsistent state: next_index={signer.next_index} but "
                f"{spent} keys are marked spent; refusing to load"
            )
        return signer
