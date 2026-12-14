import unittest
from pathlib import Path

from constants import (
    ECOSYSTEM_PROTOCOL,
    ECOSYSTEM_PROTOCOL_VERSION,
    PROJECT_PROTOCOL_MODULES,
    PROTOCOL_UPGRADE_FREQUENCY,
)


class EcosystemConstantsTest(unittest.TestCase):
    def test_registry_points_at_real_protocol_modules(self):
        self.assertEqual(ECOSYSTEM_PROTOCOL_VERSION, "0.1.0")
        self.assertEqual(PROTOCOL_UPGRADE_FREQUENCY, 7200)
        self.assertIn("Open-source", ECOSYSTEM_PROTOCOL)
        for module in PROJECT_PROTOCOL_MODULES:
            self.assertTrue(Path(module).is_file(), module)


if __name__ == "__main__":
    unittest.main()
