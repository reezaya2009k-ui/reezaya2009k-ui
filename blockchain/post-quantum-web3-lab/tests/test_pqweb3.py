"""Tests for the Post-Quantum Web3 Lab. Run: python -m unittest discover -s tests -v"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from pqweb3 import (
    Asset,
    LegacyAccount,
    MerkleSigner,
    MerkleTree,
    MigrationSimulator,
    OneTimeKeyReuseError,
    StateExhaustedError,
    assess_asset,
    assess_inventory,
    commit,
    domain_hash,
    generate_keypair,
    verify,
    verify_commitment,
    verify_proof,
)
from pqweb3.cli import main as cli_main
from pqweb3.lamport import LamportPrivateKey, LamportSignature
from pqweb3.merkle import MerkleSignature


class TestHashingAndCommitments(unittest.TestCase):
    def test_domain_separation(self):
        self.assertNotEqual(domain_hash("a", b"x"), domain_hash("b", b"x"))

    def test_length_prefixing_prevents_split_ambiguity(self):
        self.assertNotEqual(domain_hash("d", b"ab", b"c"), domain_hash("d", b"a", b"bc"))

    def test_commitment_round_trip(self):
        c = commit(b"pq-root-goes-here")
        self.assertTrue(verify_commitment(b"pq-root-goes-here", c.salt, c.commitment))

    def test_commitment_rejects_wrong_value_and_salt(self):
        c = commit(b"real value")
        self.assertFalse(verify_commitment(b"fake value", c.salt, c.commitment))
        other = commit(b"real value")
        self.assertFalse(verify_commitment(b"real value", other.salt, c.commitment))
        self.assertNotEqual(c.commitment, other.commitment)  # salt hides

    def test_short_salt_refused(self):
        with self.assertRaises(ValueError):
            commit(b"x", salt=b"tiny")


class TestLamport(unittest.TestCase):
    def test_sign_and_verify(self):
        private, public = generate_keypair()
        sig = private.sign(b"hello post-quantum world")
        self.assertTrue(verify(public, b"hello post-quantum world", sig))

    def test_wrong_message_fails(self):
        private, public = generate_keypair()
        sig = private.sign(b"pay alice 10")
        self.assertFalse(verify(public, b"pay mallory 10", sig))

    def test_tampered_signature_fails(self):
        private, public = generate_keypair()
        sig = private.sign(b"message")
        forged = LamportSignature((bytes(32),) + sig.elements[1:])
        self.assertFalse(verify(public, b"message", forged))

    def test_reuse_is_refused(self):
        private, _ = generate_keypair()
        private.sign(b"first")
        with self.assertRaises(OneTimeKeyReuseError):
            private.sign(b"second")

    def test_sizes_are_the_honest_ones(self):
        private, public = generate_keypair()
        sig = private.sign(b"x")
        self.assertEqual(private.size_bytes, 16384)
        self.assertEqual(public.size_bytes, 16384)
        self.assertEqual(sig.size_bytes, 8192)

    def test_serialisation_preserves_spent_flag(self):
        private, public = generate_keypair()
        private.sign(b"spent")
        restored = LamportPrivateKey.from_dict(private.to_dict())
        self.assertTrue(restored.used)
        with self.assertRaises(OneTimeKeyReuseError):
            restored.sign(b"again")
        self.assertEqual(restored.public_key().fingerprint, public.fingerprint)

    def test_seeded_keygen_is_deterministic(self):
        _, pub_a = generate_keypair(seed=b"s" * 32)
        _, pub_b = generate_keypair(seed=b"s" * 32)
        self.assertEqual(pub_a.fingerprint, pub_b.fingerprint)


class TestMerkleTree(unittest.TestCase):
    def test_every_leaf_proves(self):
        leaves = [f"leaf-{i}".encode() for i in range(7)]  # odd count on purpose
        tree = MerkleTree(leaves)
        for i, leaf in enumerate(leaves):
            self.assertTrue(verify_proof(tree.root, leaf, tree.proof(i)), f"leaf {i}")

    def test_wrong_leaf_fails(self):
        tree = MerkleTree([b"a", b"b", b"c", b"d"])
        self.assertFalse(verify_proof(tree.root, b"mallory", tree.proof(0)))

    def test_single_leaf_tree(self):
        tree = MerkleTree([b"only"])
        self.assertTrue(verify_proof(tree.root, b"only", tree.proof(0)))

    def test_empty_tree_and_bad_index_refused(self):
        with self.assertRaises(ValueError):
            MerkleTree([])
        with self.assertRaises(IndexError):
            MerkleTree([b"a"]).proof(5)


class TestMerkleSigner(unittest.TestCase):
    def test_many_signatures_one_root(self):
        signer = MerkleSigner(height=3)  # 8 signatures
        root = signer.root
        for i in range(8):
            message = f"tx {i}".encode()
            sig = signer.sign(message)
            self.assertEqual(sig.index, i)
            self.assertTrue(MerkleSigner.verify(root, message, sig))
        self.assertEqual(signer.remaining, 0)

    def test_exhaustion_is_refused(self):
        signer = MerkleSigner(height=1)
        signer.sign(b"one")
        signer.sign(b"two")
        with self.assertRaises(StateExhaustedError):
            signer.sign(b"three")

    def test_tampered_message_and_wrong_root_fail(self):
        signer = MerkleSigner(height=2)
        other = MerkleSigner(height=2)
        sig = signer.sign(b"real")
        self.assertFalse(MerkleSigner.verify(signer.root, b"fake", sig))
        self.assertFalse(MerkleSigner.verify(other.root, b"real", sig))

    def test_signature_serialisation_round_trip(self):
        signer = MerkleSigner(height=2)
        sig = signer.sign(b"round trip")
        restored = MerkleSignature.from_dict(sig.to_dict())
        self.assertTrue(MerkleSigner.verify(signer.root, b"round trip", restored))

    def test_state_round_trip_continues_without_reuse(self):
        signer = MerkleSigner(height=2)
        signer.sign(b"first")
        restored = MerkleSigner.from_state_dict(signer.to_state_dict())
        self.assertEqual(restored.root, signer.root)
        self.assertEqual(restored.next_index, 1)
        sig = restored.sign(b"second")
        self.assertEqual(sig.index, 1)
        self.assertTrue(MerkleSigner.verify(restored.root, b"second", sig))

    def test_rolled_back_state_is_detected(self):
        signer = MerkleSigner(height=2)
        signer.sign(b"first")
        state = signer.to_state_dict()
        state["next_index"] = 0  # attacker/restore tries to rewind
        with self.assertRaises(ValueError):
            MerkleSigner.from_state_dict(state)


class TestRisk(unittest.TestCase):
    def test_exposed_ecdsa_scores_high(self):
        report = assess_asset(Asset(
            name="hot wallet", algorithm="ecdsa", public_key_exposed=True,
            address_reused=True, value_usd=100_000, years_to_protect=10,
        ))
        self.assertGreaterEqual(report.score, 80)
        self.assertEqual(report.level, "critical")
        self.assertEqual(report.quantum_threat, "Shor")
        self.assertTrue(report.factors)
        self.assertTrue(report.recommendations)

    def test_post_quantum_scores_low(self):
        report = assess_asset(Asset(name="new wallet", algorithm="ml-dsa",
                                    value_usd=100_000, years_to_protect=10))
        self.assertLess(report.score, 40)
        self.assertEqual(report.quantum_threat, "none known")

    def test_exposure_and_horizon_increase_score(self):
        base = assess_asset(Asset(name="a", algorithm="ecdsa"))
        exposed = assess_asset(Asset(name="a", algorithm="ecdsa",
                                     public_key_exposed=True, years_to_protect=10))
        self.assertGreater(exposed.score, base.score)

    def test_unknown_algorithm_is_flagged(self):
        report = assess_asset(Asset(name="mystery", algorithm="rot13-plus"))
        self.assertEqual(report.quantum_threat, "unknown")

    def test_inventory_weights_value_and_surfaces_worst(self):
        report = assess_inventory([
            Asset(name="legacy", algorithm="ecdsa", public_key_exposed=True,
                  value_usd=90_000, years_to_protect=5),
            Asset(name="pq", algorithm="slh-dsa", value_usd=10_000),
        ])
        self.assertEqual(report.reports[0].name, "legacy")
        self.assertEqual(report.value_at_high_risk_usd, 90_000)
        self.assertGreater(report.overall_score, 40)


class TestMigration(unittest.TestCase):
    def test_full_migration(self):
        legacy = LegacyAccount(name="Alice", balance=100.0, public_key_exposed=True)
        report = MigrationSimulator(legacy).run()
        self.assertEqual(report.amount_moved, 100.0)
        self.assertEqual(report.legacy_balance_after, 0.0)
        self.assertEqual(report.pq_balance_after, 100.0)
        self.assertTrue(report.commitment_verified)
        self.assertTrue(report.acceptance_signature_verified)
        self.assertTrue(legacy.retired)
        self.assertTrue(report.pq_address.startswith("pq1"))
        self.assertEqual([s.step for s in report.steps],
                         ["inventory", "pre-commit", "reveal",
                          "legacy-authorise", "pq-accept", "transfer"])

    def test_partial_migration_warns_about_leftovers(self):
        report = MigrationSimulator(
            LegacyAccount(name="Bob", balance=50.0)
        ).run(amount=20.0)
        self.assertEqual(report.legacy_balance_after, 30.0)
        self.assertTrue(any("remains on the retired" in w for w in report.warnings))

    def test_overspend_and_double_migration_refused(self):
        sim = MigrationSimulator(LegacyAccount(name="Eve", balance=10.0))
        with self.assertRaises(ValueError):
            sim.run(amount=11.0)
        sim.run()
        with self.assertRaises(RuntimeError):
            sim.run()

    def test_audit_log_is_hash_chained(self):
        report = MigrationSimulator(LegacyAccount(name="A", balance=1.0)).run()
        hashes = [s.hash for s in report.steps]
        self.assertEqual(len(hashes), len(set(hashes)))


class TestCLI(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_demo_runs(self):
        code, out, _ = self.run_cli(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("VALID", out)
        self.assertIn("refused", out)

    def test_lamport_file_flow_and_reuse_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = str(Path(tmp) / "keys.json")
            sig = str(Path(tmp) / "sig.json")
            self.assertEqual(self.run_cli(["lamport-keygen", "--out", key])[0], 0)
            self.assertEqual(self.run_cli(
                ["lamport-sign", "--key", key, "--message", "hi", "--out", sig])[0], 0)
            code, out, _ = self.run_cli(
                ["lamport-verify", "--key", key, "--message", "hi", "--sig", sig])
            self.assertEqual((code, out.strip()), (0, "VALID"))
            code, out, _ = self.run_cli(
                ["lamport-verify", "--key", key, "--message", "bye", "--sig", sig])
            self.assertEqual((code, out.strip()), (1, "INVALID"))
            # The spent flag was persisted: signing again must be refused.
            code, _, err = self.run_cli(
                ["lamport-sign", "--key", key, "--message", "again", "--out", sig])
            self.assertEqual(code, 1)
            self.assertIn("refused", err)

    def test_merkle_risk_migrate_commit_commands(self):
        code, out, _ = self.run_cli(
            ["merkle", "--leaves", "a,b,c,d", "--index", "2", "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["verified"])

        code, out, _ = self.run_cli(
            ["risk", "--algorithm", "ecdsa", "--exposed", "--json"])
        self.assertEqual(code, 0)
        self.assertGreaterEqual(json.loads(out)["score"], 60)

        code, out, _ = self.run_cli(["migrate", "--balance", "25", "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["acceptance_signature_verified"])

        code, out, _ = self.run_cli(["commit", "--value", "secret-root"])
        data = json.loads(out)
        code, out, _ = self.run_cli(
            ["verify-commit", "--value", "secret-root",
             "--salt", data["salt"], "--commitment", data["commitment"]])
        self.assertEqual((code, out.strip()), (0, "VALID"))


if __name__ == "__main__":
    unittest.main()
