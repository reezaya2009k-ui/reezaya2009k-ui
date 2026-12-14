"""Wallet migration simulator: legacy key -> post-quantum key.

This models the *shape* of a migration, not a real chain. There is no
ECDSA here and no network: the legacy account is a labelled stand-in
whose authorisation step is recorded as simulated, while the
post-quantum side uses this project's real Merkle/Lamport signatures.
The point is to rehearse the sequence and its failure modes:

1. Inventory the legacy account and score its quantum risk.
2. Generate the post-quantum wallet (a Merkle signer; root = public key).
3. Pre-commit: publish a hash commitment to the new root *while the
   legacy key is still trusted*, so a later reveal proves the migration
   target was chosen before any quantum attacker could forge legacy
   signatures.
4. Reveal the commitment and verify it.
5. Authorise the transfer from the legacy account (simulated step --
   on a real chain this is the legacy signature) and have the new
   wallet sign an acceptance with a real hash-based signature.
6. Move the balance, verify the acceptance signature against the root,
   retire the legacy account, and warn about anything left behind.

Every step is appended to a hash-chained audit log, so editing an
earlier step invalidates every later hash.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field

from .hashing import commit, domain_hash, verify_commitment
from .merkle import MerkleSigner
from .risk import Asset, RiskReport, assess_asset


def _legacy_address(seed: bytes) -> str:
    return "legacy1" + domain_hash("pqweb3/legacy-address/v1", seed).hex()[:40]


@dataclass
class LegacyAccount:
    """A stand-in for an ECDSA-style account. No real curve math."""

    name: str
    balance: float
    public_key_exposed: bool = True
    address_reused: bool = False
    retired: bool = False
    _seed: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)

    @property
    def address(self) -> str:
        return _legacy_address(self._seed)


@dataclass
class PQAccount:
    """A post-quantum account backed by a real Merkle signer."""

    name: str
    signer: MerkleSigner
    balance: float = 0.0

    @property
    def address(self) -> str:
        # Simulated address format for this lab only. Not a chain address.
        return "pq1" + self.signer.root_hex[:40]

    @property
    def public_key_root(self) -> str:
        return self.signer.root_hex


@dataclass
class AuditStep:
    step: str
    detail: str
    hash: str

    def to_dict(self) -> dict:
        return {"step": self.step, "detail": self.detail, "hash": self.hash}


@dataclass
class MigrationReport:
    owner: str
    legacy_address: str
    pq_address: str
    pq_public_key_root: str
    amount_moved: float
    legacy_balance_after: float
    pq_balance_after: float
    commitment: str
    commitment_verified: bool
    acceptance_signature_verified: bool
    acceptance_signature_index: int
    acceptance_signature_bytes: int
    signer_signatures_remaining: int
    risk_before: RiskReport
    steps: list[AuditStep]
    warnings: list[str]

    def to_dict(self) -> dict:
        return {
            "owner": self.owner,
            "legacy_address": self.legacy_address,
            "pq_address": self.pq_address,
            "pq_public_key_root": self.pq_public_key_root,
            "amount_moved": self.amount_moved,
            "legacy_balance_after": self.legacy_balance_after,
            "pq_balance_after": self.pq_balance_after,
            "commitment": self.commitment,
            "commitment_verified": self.commitment_verified,
            "acceptance_signature_verified": self.acceptance_signature_verified,
            "acceptance_signature_index": self.acceptance_signature_index,
            "acceptance_signature_bytes": self.acceptance_signature_bytes,
            "signer_signatures_remaining": self.signer_signatures_remaining,
            "risk_before": self.risk_before.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
            "warnings": self.warnings,
        }


class MigrationSimulator:
    """Runs one migration and refuses the mistakes that matter."""

    def __init__(self, legacy: LegacyAccount, pq_height: int = 3):
        self.legacy = legacy
        self.pq = PQAccount(
            name=legacy.name, signer=MerkleSigner(height=pq_height)
        )
        self._steps: list[AuditStep] = []
        self._last_hash = domain_hash("pqweb3/audit-genesis/v1", legacy.address.encode())
        self._migrated = False

    def _log(self, step: str, detail: str) -> None:
        payload = json.dumps({"step": step, "detail": detail}, sort_keys=True).encode()
        digest = domain_hash("pqweb3/audit-step/v1", self._last_hash, payload)
        self._last_hash = digest
        self._steps.append(AuditStep(step=step, detail=detail, hash=digest.hex()))

    def run(self, amount: float | None = None) -> MigrationReport:
        if self._migrated:
            raise RuntimeError("this simulator has already migrated; start a new one")
        if self.legacy.retired:
            raise RuntimeError("legacy account is already retired")
        if amount is None:
            amount = self.legacy.balance
        if amount <= 0:
            raise ValueError("amount must be positive")
        if amount > self.legacy.balance:
            raise ValueError(
                f"insufficient balance: have {self.legacy.balance}, tried to move {amount}"
            )
        warnings: list[str] = []

        # 1. Inventory + risk.
        risk = assess_asset(
            Asset(
                name=self.legacy.name,
                algorithm="ecdsa",
                public_key_exposed=self.legacy.public_key_exposed,
                address_reused=self.legacy.address_reused,
                value_usd=self.legacy.balance,
                years_to_protect=5,
            )
        )
        self._log(
            "inventory",
            f"legacy {self.legacy.address} balance={self.legacy.balance} "
            f"risk={risk.level} ({risk.score}/100)",
        )

        # 2-3. PQ wallet exists; pre-commit to its root.
        commitment = commit(bytes.fromhex(self.pq.public_key_root))
        self._log(
            "pre-commit",
            f"published commitment {commitment.commitment[:16]}... to the "
            "post-quantum root while the legacy key is still trusted",
        )

        # 4. Reveal + verify.
        verified = verify_commitment(
            bytes.fromhex(self.pq.public_key_root),
            commitment.salt,
            commitment.commitment,
        )
        if not verified:
            raise RuntimeError("commitment reveal failed verification; aborting")
        self._log("reveal", "commitment opened and verified against the PQ root")

        # 5. Legacy authorisation (simulated) + real PQ acceptance signature.
        self._log(
            "legacy-authorise",
            "SIMULATED legacy signature authorising the transfer "
            "(no ECDSA in this lab; on-chain this is the legacy spend)",
        )
        acceptance_message = (
            f"pqweb3-migration-acceptance|{self.legacy.address}|"
            f"{self.pq.address}|{amount}"
        ).encode()
        signature = self.pq.signer.sign(acceptance_message)
        signature_ok = MerkleSigner.verify(
            self.pq.signer.root, acceptance_message, signature
        )
        if not signature_ok:
            raise RuntimeError("PQ acceptance signature failed verification; aborting")
        self._log(
            "pq-accept",
            f"hash-based signature #{signature.index} verified against root "
            f"({signature.size_bytes} bytes on the wire)",
        )

        # 6. Move funds, retire legacy, warn about leftovers.
        self.legacy.balance -= amount
        self.pq.balance += amount
        self.legacy.retired = True
        self._migrated = True
        self._log(
            "transfer",
            f"moved {amount} to {self.pq.address}; legacy retired",
        )
        if self.legacy.balance > 0:
            warnings.append(
                f"{self.legacy.balance} remains on the retired legacy account; "
                "it stays exposed to a future quantum attacker"
            )
        if self.legacy.public_key_exposed:
            warnings.append(
                "legacy public key was exposed: never reuse this account, "
                "even for small amounts"
            )
        warnings.append(
            f"PQ signer has {self.pq.signer.remaining} signatures left; "
            "plan the next migration before it runs out"
        )

        return MigrationReport(
            owner=self.legacy.name,
            legacy_address=self.legacy.address,
            pq_address=self.pq.address,
            pq_public_key_root=self.pq.public_key_root,
            amount_moved=amount,
            legacy_balance_after=self.legacy.balance,
            pq_balance_after=self.pq.balance,
            commitment=commitment.commitment,
            commitment_verified=verified,
            acceptance_signature_verified=signature_ok,
            acceptance_signature_index=signature.index,
            acceptance_signature_bytes=signature.size_bytes,
            signer_signatures_remaining=self.pq.signer.remaining,
            risk_before=risk,
            steps=list(self._steps),
            warnings=warnings,
        )
