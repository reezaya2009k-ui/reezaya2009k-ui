"""Quantum risk assessment for keys, wallets, and stored data.

This is a transparent heuristic, not a prediction. Nobody knows when a
cryptographically relevant quantum computer will exist, and this module
does not pretend to. What it does is combine the factors that actually
drive exposure -- algorithm family, whether the public key is already
public, how long the asset must stay safe, how much value sits behind
it, and whether you can rotate -- into a score whose every point is
explained in the report. If you disagree with a weight, you can see it,
argue with it, and change it. That is the point of a lab.

Background in one paragraph: Shor's algorithm breaks RSA, Diffie-Hellman,
and elliptic-curve cryptography (ECDSA, Ed25519, Schnorr) in polynomial
time on a large fault-tolerant quantum computer. Grover's algorithm
only speeds up brute force quadratically, so symmetric ciphers and hash
functions mostly need larger parameters, not replacement. Lattice-based
(ML-KEM, ML-DSA) and hash-based (SLH-DSA, XMSS, LMS) schemes are the
standardised post-quantum replacements.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

# algorithm -> (quantum threat, base score 0..60, note)
_ALGORITHMS: dict[str, tuple[str, int, str]] = {
    "rsa": ("Shor", 55, "factoring falls to Shor's algorithm"),
    "ecdsa": ("Shor", 55, "discrete log falls to Shor's algorithm; most chains use this"),
    "ed25519": ("Shor", 55, "elliptic-curve discrete log falls to Shor's algorithm"),
    "schnorr": ("Shor", 55, "discrete log falls to Shor's algorithm"),
    "ecdh": ("Shor", 55, "key exchange falls to Shor's algorithm; harvest-now-decrypt-later applies"),
    "dh": ("Shor", 55, "discrete log falls to Shor's algorithm"),
    "aes-128": ("Grover", 25, "Grover halves effective strength to ~64 bits; prefer AES-256"),
    "aes-256": ("Grover", 8, "Grover leaves ~128 bits of strength; generally acceptable"),
    "sha256": ("Grover", 10, "preimage resistance ~128 bits under Grover; collision bounds differ"),
    "sha3-256": ("Grover", 10, "preimage resistance ~128 bits under Grover"),
    "ml-kem": ("none known", 5, "NIST FIPS 203 lattice key encapsulation"),
    "ml-dsa": ("none known", 5, "NIST FIPS 204 lattice signatures"),
    "slh-dsa": ("none known", 5, "NIST FIPS 205 stateless hash-based signatures"),
    "xmss": ("none known", 8, "stateful hash-based signatures (RFC 8391); state reuse is the risk"),
    "lms": ("none known", 8, "stateful hash-based signatures (RFC 8554); state reuse is the risk"),
    "lamport": ("none known", 12, "one-time hash-based signatures; reuse and size are the risks"),
}

SHOR_VULNERABLE = {name for name, (threat, _, _) in _ALGORITHMS.items() if threat == "Shor"}


@dataclass
class Asset:
    """One thing you are protecting: a wallet, a key, an archive."""

    name: str
    algorithm: str
    key_bits: int = 256
    public_key_exposed: bool = False
    address_reused: bool = False
    value_usd: float = 0.0
    years_to_protect: float = 1.0
    can_rotate: bool = True

    def __post_init__(self) -> None:
        self.algorithm = self.algorithm.strip().lower()
        if self.value_usd < 0 or self.years_to_protect < 0:
            raise ValueError("value and years_to_protect must not be negative")


@dataclass
class RiskReport:
    name: str
    algorithm: str
    quantum_threat: str
    score: int  # 0 (minimal) .. 100 (critical)
    level: str  # minimal | low | medium | high | critical
    factors: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "algorithm": self.algorithm,
            "quantum_threat": self.quantum_threat,
            "score": self.score,
            "level": self.level,
            "factors": self.factors,
            "recommendations": self.recommendations,
        }


def _level(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "minimal"


def assess_asset(asset: Asset) -> RiskReport:
    """Score one asset. Every point added is named in ``factors``."""
    threat, score, note = _ALGORITHMS.get(
        asset.algorithm,
        ("unknown", 35, "unrecognised algorithm; uncertainty itself is a risk"),
    )
    factors = [f"algorithm {asset.algorithm}: {note} (+{score})"]
    recommendations: list[str] = []

    if threat == "Shor" and asset.key_bits < 2048 and asset.algorithm == "rsa":
        score += 10
        factors.append("RSA key below 2048 bits is weak even classically (+10)")

    if asset.public_key_exposed and threat == "Shor":
        # An exposed public key can be attacked offline, at leisure,
        # the moment the hardware exists. A hashed address at least
        # forces the attacker to wait for a spend to reveal the key.
        score += 15
        factors.append("public key already exposed: offline attack possible (+15)")
        recommendations.append(
            "treat this key as first in line for migration; do not add funds"
        )
    elif asset.public_key_exposed:
        score += 3
        factors.append("public key exposed (+3)")

    if asset.address_reused and threat == "Shor":
        score += 8
        factors.append("address reuse links balances and exposes the key (+8)")
        recommendations.append("stop reusing this address")

    if asset.years_to_protect >= 10:
        score += 10
        factors.append("must stay safe 10+ years: harvest-now-decrypt-later window (+10)")
    elif asset.years_to_protect >= 5:
        score += 6
        factors.append("must stay safe 5+ years (+6)")
    elif asset.years_to_protect >= 2:
        score += 3
        factors.append("must stay safe 2+ years (+3)")

    if asset.value_usd > 0:
        # Log scale: each order of magnitude of value adds a little.
        value_points = min(10, int(math.log10(asset.value_usd + 1)))
        if value_points:
            score += value_points
            factors.append(
                f"value at risk ${asset.value_usd:,.0f} makes it a target (+{value_points})"
            )

    if not asset.can_rotate:
        score += 8
        factors.append("cannot rotate to a new key: migration may be impossible (+8)")
        recommendations.append(
            "plan an exit path now; an unrotatable Shor-vulnerable key is stranded value"
        )

    score = max(0, min(100, score))

    if threat == "Shor":
        recommendations.append(
            "migrate to a post-quantum scheme (ML-DSA or SLH-DSA) or a "
            "hash-based scheme before the key must be trusted long-term"
        )
        recommendations.append(
            "pre-commit to the new post-quantum public key while the legacy "
            "key is still trustworthy (see docs/migration-guide.md)"
        )
    elif threat == "Grover":
        recommendations.append("prefer 256-bit parameters; no algorithm change needed")
    elif threat == "unknown":
        recommendations.append("identify the algorithm before trusting this asset")

    return RiskReport(
        name=asset.name,
        algorithm=asset.algorithm,
        quantum_threat=threat,
        score=score,
        level=_level(score),
        factors=factors,
        recommendations=recommendations,
    )


@dataclass
class InventoryReport:
    reports: list[RiskReport]
    overall_score: int
    overall_level: str
    total_value_usd: float
    value_at_high_risk_usd: float

    def to_dict(self) -> dict:
        return {
            "overall_score": self.overall_score,
            "overall_level": self.overall_level,
            "total_value_usd": self.total_value_usd,
            "value_at_high_risk_usd": self.value_at_high_risk_usd,
            "assets": [r.to_dict() for r in self.reports],
        }


def assess_inventory(assets: list[Asset]) -> InventoryReport:
    """Assess many assets. Overall score is value-weighted, floored by
    the single worst asset at half weight -- one critical wallet should
    not hide inside a healthy average."""
    if not assets:
        raise ValueError("inventory is empty")
    reports = [assess_asset(a) for a in assets]
    total_value = sum(a.value_usd for a in assets)
    if total_value > 0:
        weighted = sum(r.score * a.value_usd for r, a in zip(reports, assets)) / total_value
    else:
        weighted = sum(r.score for r in reports) / len(reports)
    worst = max(r.score for r in reports)
    overall = int(round(max(weighted, worst * 0.5)))
    high_risk_value = sum(
        a.value_usd for a, r in zip(assets, reports) if r.score >= 60
    )
    return InventoryReport(
        reports=sorted(reports, key=lambda r: r.score, reverse=True),
        overall_score=overall,
        overall_level=_level(overall),
        total_value_usd=total_value,
        value_at_high_risk_usd=high_risk_value,
    )
