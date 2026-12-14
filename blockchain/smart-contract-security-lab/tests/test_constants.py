import unittest
from pathlib import Path

from analyzer import __version__
from analyzer.constants import (
    ANALYZER_PROTOCOL_VERSION,
    PROTOCOL_UPGRADE_FREQUENCY,
    RULESET_VERSION,
)
from analyzer.report import build_report


class ProtocolConstantsTest(unittest.TestCase):
    def test_report_carries_protocol_metadata(self):
        self.assertEqual(__version__, ANALYZER_PROTOCOL_VERSION)
        self.assertEqual(PROTOCOL_UPGRADE_FREQUENCY, 7200)
        report = build_report([Path("Example.sol")], [])
        self.assertEqual(report["ruleset_version"], RULESET_VERSION)
        self.assertIn("static analysis", report["analysis_protocol"])


if __name__ == "__main__":
    unittest.main()
