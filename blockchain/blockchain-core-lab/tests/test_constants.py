import unittest

from blockchain_core_lab import (
    NETWORK_PROTOCOL,
    NETWORK_PROTOCOL_VERSION,
    PROTOCOL_UPGRADE_FREQUENCY,
    Blockchain,
    __version__,
)
from blockchain_core_lab.constants import DEFAULT_DIFFICULTY


class ProtocolConstantsTest(unittest.TestCase):
    def test_constants_drive_package_and_chain_metadata(self):
        self.assertEqual(__version__, NETWORK_PROTOCOL_VERSION)
        self.assertEqual(PROTOCOL_UPGRADE_FREQUENCY, 7200)
        self.assertIn("Proof of Work", NETWORK_PROTOCOL)
        chain = Blockchain()
        self.assertEqual(chain.difficulty, DEFAULT_DIFFICULTY)
        self.assertEqual(chain.to_dict()["protocol_version"], NETWORK_PROTOCOL_VERSION)


if __name__ == "__main__":
    unittest.main()
