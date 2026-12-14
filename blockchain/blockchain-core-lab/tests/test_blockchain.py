import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blockchain_core_lab import (  # noqa: E402
    Blockchain,
    BlockchainError,
    Transaction,
    Wallet,
    load_chain,
    merkle_proof,
    merkle_root,
    save_chain,
    verify_proof,
)
from blockchain_core_lab.cli import main as cli_main  # noqa: E402


def leaf(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class MerkleTests(unittest.TestCase):
    def test_empty_root_is_sha256_of_empty_string(self):
        self.assertEqual(merkle_root([]), hashlib.sha256(b"").hexdigest())

    def test_single_leaf_is_its_own_root(self):
        self.assertEqual(merkle_root([leaf("a")]), leaf("a"))

    def test_root_changes_when_a_leaf_changes(self):
        leaves = [leaf("a"), leaf("b"), leaf("c")]
        changed = [leaf("a"), leaf("b"), leaf("tampered")]
        self.assertNotEqual(merkle_root(leaves), merkle_root(changed))

    def test_inclusion_proof_verifies_for_every_leaf(self):
        leaves = [leaf(str(i)) for i in range(5)]  # odd count on purpose
        root = merkle_root(leaves)
        for index, value in enumerate(leaves):
            proof = merkle_proof(leaves, index)
            self.assertTrue(verify_proof(value, proof, root), f"leaf {index}")

    def test_proof_rejects_a_foreign_leaf(self):
        leaves = [leaf("a"), leaf("b")]
        proof = merkle_proof(leaves, 0)
        self.assertFalse(verify_proof(leaf("outsider"), proof, merkle_root(leaves)))


class WalletTests(unittest.TestCase):
    def test_address_is_stable_and_prefixed(self):
        wallet = Wallet(secret="test-secret")
        self.assertTrue(wallet.address.startswith("bcl"))
        self.assertEqual(wallet.address, Wallet(secret="test-secret").address)

    def test_sign_and_verify_round_trip(self):
        alice, bob = Wallet.create(), Wallet.create()
        tx = alice.create_transaction(bob.address, 10, timestamp=1000.0)
        self.assertTrue(alice.verify(tx))

    def test_tampered_amount_fails_verification(self):
        alice, bob = Wallet.create(), Wallet.create()
        tx = alice.create_transaction(bob.address, 10, timestamp=1000.0)
        tx.amount = 999
        self.assertFalse(alice.verify(tx))

    def test_cannot_sign_for_another_wallet(self):
        alice, bob = Wallet.create(), Wallet.create()
        tx = Transaction(sender=bob.address, recipient=alice.address, amount=1)
        with self.assertRaises(ValueError):
            alice.sign(tx)

    def test_wallet_file_round_trip(self):
        wallet = Wallet.create()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wallet.json"
            wallet.save(path)
            self.assertEqual(Wallet.load(path).address, wallet.address)


class ChainTests(unittest.TestCase):
    def setUp(self):
        self.alice = Wallet.create()
        self.bob = Wallet.create()
        self.chain = Blockchain(
            difficulty=2, genesis_recipient=self.alice.address, timestamp=1000.0
        )

    def test_genesis_allocation_and_validity(self):
        self.assertEqual(self.chain.get_balance(self.alice.address), 100)
        self.assertTrue(self.chain.is_valid())
        self.assertEqual(self.chain.blocks[0].previous_hash, "0" * 64)

    def test_mined_block_meets_difficulty(self):
        block = self.chain.mine_pending_transactions(self.bob.address)
        self.assertTrue(block.hash.startswith("00"))
        self.assertEqual(block.previous_hash, self.chain.blocks[0].hash)

    def test_transfer_flow_and_reward(self):
        tx = self.alice.create_transaction(self.bob.address, 25)
        self.chain.add_transaction(tx)
        self.chain.mine_pending_transactions(self.alice.address)
        self.assertEqual(self.chain.get_balance(self.bob.address), 25)
        # 100 genesis - 25 sent + 50 mining reward
        self.assertEqual(self.chain.get_balance(self.alice.address), 125)
        self.assertTrue(self.chain.is_valid())

    def test_insufficient_balance_is_rejected(self):
        tx = self.alice.create_transaction(self.bob.address, 10_000)
        with self.assertRaises(BlockchainError):
            self.chain.add_transaction(tx)

    def test_pending_double_spend_is_rejected(self):
        self.chain.add_transaction(self.alice.create_transaction(self.bob.address, 80))
        with self.assertRaises(BlockchainError):
            self.chain.add_transaction(self.alice.create_transaction(self.bob.address, 80))

    def test_pending_incoming_does_not_fund_a_spend(self):
        self.chain.add_transaction(self.alice.create_transaction(self.bob.address, 50))
        with self.assertRaises(BlockchainError):
            self.chain.add_transaction(self.bob.create_transaction(self.alice.address, 10))

    def test_invalid_amounts_and_system_sender_are_rejected(self):
        for amount in (0, -5):
            tx = self.alice.create_transaction(self.bob.address, amount)
            with self.assertRaises(BlockchainError):
                self.chain.add_transaction(tx)
        forged = Transaction(sender="SYSTEM", recipient=self.bob.address, amount=5,
                             signature="x")
        with self.assertRaises(BlockchainError):
            self.chain.add_transaction(forged)

    def test_unsigned_transaction_is_rejected(self):
        tx = Transaction(sender=self.alice.address, recipient=self.bob.address, amount=5)
        with self.assertRaises(BlockchainError):
            self.chain.add_transaction(tx)

    def test_tampering_with_a_confirmed_amount_breaks_validation(self):
        self.chain.add_transaction(self.alice.create_transaction(self.bob.address, 25))
        self.chain.mine_pending_transactions(self.alice.address)
        self.chain.blocks[1].transactions[1].amount = 2500
        ok, errors = self.chain.validate()
        self.assertFalse(ok)
        self.assertTrue(any("merkle_root" in e for e in errors))

    def test_tampering_with_previous_hash_breaks_validation(self):
        self.chain.mine_pending_transactions(self.alice.address)
        self.chain.blocks[1].previous_hash = "f" * 64
        ok, errors = self.chain.validate()
        self.assertFalse(ok)
        self.assertTrue(any("previous_hash" in e for e in errors))

    def test_overspend_inside_a_block_is_caught_by_validation(self):
        # Bypass the mempool checks by editing a mined block's transactions
        # and re-mining it: validation must still catch the overspend.
        block = self.chain.mine_pending_transactions(self.alice.address)
        block.transactions.append(
            Transaction(sender=self.bob.address, recipient=self.alice.address,
                        amount=999, signature="x")
        )
        block.mine()
        ok, errors = self.chain.validate()
        self.assertFalse(ok)
        self.assertTrue(any("spends" in e for e in errors))


class StorageAndCliTests(unittest.TestCase):
    def test_json_round_trip_preserves_chain(self):
        alice, bob = Wallet.create(), Wallet.create()
        chain = Blockchain(difficulty=2, genesis_recipient=alice.address)
        chain.add_transaction(alice.create_transaction(bob.address, 7, note="hi"))
        chain.mine_pending_transactions(alice.address)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chain.json"
            save_chain(chain, path)
            loaded = load_chain(path)
        self.assertEqual(loaded.latest_block.hash, chain.latest_block.hash)
        self.assertEqual(loaded.get_balance(bob.address), 7)
        self.assertTrue(loaded.is_valid())

    def test_load_refuses_tampered_json(self):
        alice = Wallet.create()
        chain = Blockchain(difficulty=2, genesis_recipient=alice.address)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chain.json"
            save_chain(chain, path)
            data = json.loads(path.read_text())
            data["blocks"][0]["transactions"][0]["amount"] = 1_000_000
            path.write_text(json.dumps(data))
            with self.assertRaises(BlockchainError):
                load_chain(path)

    def test_cli_demo_runs(self):
        self.assertEqual(cli_main(["demo", "--difficulty", "2"]), 0)

    def test_cli_full_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            alice_file, bob_file, chain_file = (
                tmp / "alice.json", tmp / "bob.json", tmp / "chain.json",
            )
            self.assertEqual(cli_main(["wallet", "--out", str(alice_file)]), 0)
            self.assertEqual(cli_main(["wallet", "--out", str(bob_file)]), 0)
            alice = Wallet.load(alice_file)
            bob = Wallet.load(bob_file)

            self.assertEqual(cli_main([
                "init", "--file", str(chain_file), "--difficulty", "2",
                "--genesis-to", alice.address,
            ]), 0)
            self.assertEqual(cli_main([
                "transfer", "--file", str(chain_file), "--wallet", str(alice_file),
                "--to", bob.address, "--amount", "30", "--note", "rent",
            ]), 0)
            self.assertEqual(cli_main([
                "mine", "--file", str(chain_file), "--miner", alice.address,
            ]), 0)
            self.assertEqual(cli_main([
                "balance", "--file", str(chain_file), "--address", bob.address,
            ]), 0)
            self.assertEqual(cli_main(["validate", "--file", str(chain_file)]), 0)
            self.assertEqual(load_chain(chain_file).get_balance(bob.address), 30)


if __name__ == "__main__":
    unittest.main()
