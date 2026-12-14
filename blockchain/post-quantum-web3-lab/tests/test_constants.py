import unittest

from pqweb3 import NETWORK_PROTOCOL, NETWORK_PROTOCOL_VERSION, __version__
from pqweb3.cli import build_parser
from pqweb3.constants import DEFAULT_MERKLE_HEIGHT, PROTOCOL_UPGRADE_FREQUENCY


class ProtocolConstantsTest(unittest.TestCase):
    def test_constants_drive_version_and_cli_defaults(self):
        self.assertEqual(__version__, NETWORK_PROTOCOL_VERSION)
        self.assertEqual(PROTOCOL_UPGRADE_FREQUENCY, 7200)
        self.assertIn("Lamport", NETWORK_PROTOCOL)
        args = build_parser().parse_args(["migrate"])
        self.assertEqual(args.height, DEFAULT_MERKLE_HEIGHT)


if __name__ == "__main__":
    unittest.main()
