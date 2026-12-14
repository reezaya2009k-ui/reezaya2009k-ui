"""Hashing helpers and hash commitments.

Everything in this project is built from one primitive: a cryptographic
hash function from the Python standard library (SHA-256 by default).
Domain separation and length-prefixing are applied everywhere so that a
hash computed for one purpose can never be reinterpreted as a hash for
another purpose.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

SUPPORTED_ALGORITHMS = ("sha256", "sha3_256", "blake2b")


def hash_bytes(data: bytes, algorithm: str = "sha256") -> bytes:
    """Hash ``data`` with a supported algorithm and return raw bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    if algorithm == "blake2b":
        return hashlib.blake2b(bytes(data), digest_size=32).digest()
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"unsupported algorithm {algorithm!r}; choose from {SUPPORTED_ALGORITHMS}"
        )
    return hashlib.new(algorithm, bytes(data)).digest()


def domain_hash(domain: str, *parts: bytes, algorithm: str = "sha256") -> bytes:
    """Hash ``parts`` under a named domain.

    Each part is length-prefixed, which prevents ambiguity attacks where
    different splits of the same byte string would hash identically
    (for example ``("ab", "c")`` versus ``("a", "bc")``).
    """
    if not domain:
        raise ValueError("domain must not be empty")
    hasher_input = bytearray()
    encoded_domain = domain.encode("utf-8")
    hasher_input += len(encoded_domain).to_bytes(4, "big")
    hasher_input += encoded_domain
    for part in parts:
        if not isinstance(part, (bytes, bytearray)):
            raise TypeError("all parts must be bytes")
        hasher_input += len(part).to_bytes(8, "big")
        hasher_input += bytes(part)
    return hash_bytes(bytes(hasher_input), algorithm)


def fingerprint(data: bytes) -> str:
    """Short, human-comparable identifier for a byte string."""
    return hash_bytes(data).hex()[:32]


@dataclass(frozen=True)
class Commitment:
    """A hash commitment: publish ``commitment`` now, reveal later.

    The random ``salt`` is what makes the commitment hiding. Without it,
    anyone could brute-force low-entropy values (a wallet address, a
    yes/no vote) by hashing guesses and comparing. Keep the salt secret
    until you reveal.
    """

    commitment: str  # hex
    salt: str  # hex, secret until reveal

    def to_dict(self) -> dict:
        return {"commitment": self.commitment, "salt": self.salt}


def commit(value: bytes, salt: bytes | None = None) -> Commitment:
    """Commit to ``value``. Generates a fresh 32-byte salt if not given."""
    if salt is None:
        salt = secrets.token_bytes(32)
    if len(salt) < 16:
        raise ValueError("salt must be at least 16 bytes to stay hiding")
    digest = domain_hash("pqweb3/commitment/v1", salt, value)
    return Commitment(commitment=digest.hex(), salt=salt.hex())


def verify_commitment(value: bytes, salt_hex: str, commitment_hex: str) -> bool:
    """Check a reveal against a previously published commitment."""
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(commitment_hex)
    except ValueError:
        return False
    actual = domain_hash("pqweb3/commitment/v1", salt, value)
    return hmac.compare_digest(actual, expected)
