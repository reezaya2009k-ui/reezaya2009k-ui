"""Lamport one-time signatures (1979), implemented from scratch.

How it works
------------
To sign a 256-bit message digest you need, for every bit position, a
pair of secret random values. The public key is the hash of every secret.
Signing reveals exactly one secret from each pair: the left one if the
bit is 0, the right one if the bit is 1. A verifier hashes the revealed
secrets and checks them against the public key.

Why "one-time" is not a suggestion
----------------------------------
Each signature reveals half of the private key. Sign a second, different
message with the same key and you reveal the other half wherever the two
digests differ. After a handful of signatures an attacker can mix and
match revealed secrets to forge signatures on messages you never signed.
This module therefore marks a private key as spent after one signature
and refuses to sign again.

Sizes (SHA-256, 256-bit digest)
-------------------------------
Private key: 512 x 32 B = 16 KiB. Public key: 16 KiB. Signature: 8 KiB.
That size is the honest price of a signature whose security rests only
on a hash function. Production hash-based schemes (XMSS, LMS, SLH-DSA)
exist largely to manage this cost; this lab keeps the raw construction
visible so you can see exactly what they are optimising.

This is an educational implementation. It is not a NIST standard, it has
not been audited, and it must not protect real funds.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field

from .hashing import domain_hash, hash_bytes

BITS = 256
ELEMENT_BYTES = 32


class OneTimeKeyReuseError(RuntimeError):
    """Raised when a spent Lamport key is asked to sign again."""


def _expand_seed(seed: bytes, count: int) -> list[bytes]:
    """Deterministically expand a seed into ``count`` 32-byte values."""
    stream = hashlib.shake_256(domain_hash("pqweb3/lamport-seed/v1", seed))
    raw = stream.digest(count * ELEMENT_BYTES)
    return [raw[i * ELEMENT_BYTES:(i + 1) * ELEMENT_BYTES] for i in range(count)]


def _digest_bits(message: bytes) -> list[int]:
    digest = hash_bytes(message)
    return [(digest[i // 8] >> (7 - (i % 8))) & 1 for i in range(BITS)]


@dataclass
class LamportPublicKey:
    """512 hashes: two per bit position."""

    elements: tuple[tuple[bytes, bytes], ...]

    def __post_init__(self) -> None:
        if len(self.elements) != BITS:
            raise ValueError(f"public key must have {BITS} element pairs")

    @property
    def size_bytes(self) -> int:
        return BITS * 2 * ELEMENT_BYTES

    def to_bytes(self) -> bytes:
        return b"".join(left + right for left, right in self.elements)

    @property
    def fingerprint(self) -> str:
        return domain_hash("pqweb3/lamport-pubkey/v1", self.to_bytes()).hex()

    def to_dict(self) -> dict:
        return {
            "type": "lamport-public-key",
            "elements": [[left.hex(), right.hex()] for left, right in self.elements],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "LamportPublicKey":
        return cls(tuple((bytes.fromhex(a), bytes.fromhex(b)) for a, b in data["elements"]))


@dataclass
class LamportSignature:
    """256 revealed secrets, one per bit position."""

    elements: tuple[bytes, ...]

    def __post_init__(self) -> None:
        if len(self.elements) != BITS:
            raise ValueError(f"signature must have {BITS} elements")

    @property
    def size_bytes(self) -> int:
        return BITS * ELEMENT_BYTES

    def to_dict(self) -> dict:
        return {"type": "lamport-signature", "elements": [e.hex() for e in self.elements]}

    @classmethod
    def from_dict(cls, data: dict) -> "LamportSignature":
        return cls(tuple(bytes.fromhex(e) for e in data["elements"]))


@dataclass
class LamportPrivateKey:
    """512 secret values plus a spent flag. Treat serialised form as secret."""

    elements: tuple[tuple[bytes, bytes], ...]
    used: bool = field(default=False)

    def __post_init__(self) -> None:
        if len(self.elements) != BITS:
            raise ValueError(f"private key must have {BITS} element pairs")

    @property
    def size_bytes(self) -> int:
        return BITS * 2 * ELEMENT_BYTES

    def public_key(self) -> LamportPublicKey:
        return LamportPublicKey(
            tuple((hash_bytes(left), hash_bytes(right)) for left, right in self.elements)
        )

    def sign(self, message: bytes) -> LamportSignature:
        """Sign ``message`` exactly once. A second call raises."""
        if self.used:
            raise OneTimeKeyReuseError(
                "this Lamport key has already signed a message; "
                "reusing it would leak the other half of the private key"
            )
        # Mark spent *before* producing the signature so that an exception
        # or a crash mid-sign can never leave the key looking fresh.
        self.used = True
        bits = _digest_bits(message)
        return LamportSignature(
            tuple(self.elements[i][bits[i]] for i in range(BITS))
        )

    def to_dict(self) -> dict:
        return {
            "type": "lamport-private-key",
            "warning": "SECRET: anyone with this file can sign as you, once",
            "used": self.used,
            "elements": [[left.hex(), right.hex()] for left, right in self.elements],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "LamportPrivateKey":
        return cls(
            tuple((bytes.fromhex(a), bytes.fromhex(b)) for a, b in data["elements"]),
            used=bool(data.get("used", False)),
        )


def generate_keypair(
    seed: bytes | None = None,
) -> tuple[LamportPrivateKey, LamportPublicKey]:
    """Generate a fresh Lamport keypair.

    ``seed`` exists for reproducible tests and demos only. If you pass a
    guessable seed, anyone can regenerate your private key. Real keys use
    ``secrets`` randomness, which is the default.
    """
    if seed is None:
        seed = secrets.token_bytes(32)
    if len(seed) < 16:
        raise ValueError("seed must be at least 16 bytes")
    values = _expand_seed(seed, BITS * 2)
    private = LamportPrivateKey(
        tuple((values[2 * i], values[2 * i + 1]) for i in range(BITS))
    )
    return private, private.public_key()


def verify(
    public_key: LamportPublicKey, message: bytes, signature: LamportSignature
) -> bool:
    """Return True only if every revealed secret hashes to the public key."""
    bits = _digest_bits(message)
    for i in range(BITS):
        if hash_bytes(signature.elements[i]) != public_key.elements[i][bits[i]]:
            return False
    return True
