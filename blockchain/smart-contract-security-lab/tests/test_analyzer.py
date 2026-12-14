"""Unit tests for the analyzer engine and report renderers."""

import json
import unittest
from pathlib import Path

from analyzer import scan_paths, scan_text
from analyzer.report import render_json, render_markdown

ROOT = Path(__file__).resolve().parent.parent


def rule_ids(source: str) -> list[str]:
    return [f.rule_id for f in scan_text(source, "Test.sol")]


class TestReentrancyRule(unittest.TestCase):
    def test_call_before_state_update_is_flagged(self):
        source = """
        contract Vault {
            mapping(address => uint256) public balances;
            function withdraw() external {
                uint256 amount = balances[msg.sender];
                (bool ok, ) = payable(msg.sender).call{value: amount}("");
                require(ok, "failed");
                balances[msg.sender] = 0;
            }
        }
        """
        self.assertIn("SCS001", rule_ids(source))

    def test_effects_before_interaction_is_clean(self):
        source = """
        contract Vault {
            mapping(address => uint256) public balances;
            function withdraw() external {
                uint256 amount = balances[msg.sender];
                balances[msg.sender] = 0;
                (bool ok, ) = payable(msg.sender).call{value: amount}("");
                require(ok, "failed");
            }
        }
        """
        self.assertNotIn("SCS001", rule_ids(source))

    def test_reentrancy_guard_suppresses_finding(self):
        source = """
        contract Vault {
            mapping(address => uint256) public balances;
            function withdraw() external nonReentrant {
                uint256 amount = balances[msg.sender];
                (bool ok, ) = payable(msg.sender).call{value: amount}("");
                require(ok, "failed");
                balances[msg.sender] = 0;
            }
        }
        """
        self.assertNotIn("SCS001", rule_ids(source))


class TestTxOriginAndDelegatecall(unittest.TestCase):
    def test_tx_origin_flagged(self):
        source = """
        contract C {
            address public owner;
            function admin() external {
                require(tx.origin == owner, "no");
            }
        }
        """
        self.assertIn("SCS002", rule_ids(source))

    def test_msg_sender_is_clean(self):
        source = """
        contract C {
            address public owner;
            function admin() external {
                require(msg.sender == owner, "no");
            }
        }
        """
        self.assertNotIn("SCS002", rule_ids(source))

    def test_delegatecall_flagged(self):
        source = """
        contract C {
            function run(address logic, bytes calldata data) external {
                logic.delegatecall(data);
            }
        }
        """
        self.assertIn("SCS003", rule_ids(source))

    def test_patterns_in_comments_and_strings_are_ignored(self):
        source = """
        contract C {
            // Never use tx.origin or delegatecall here.
            string public note = "tx.origin delegatecall block.timestamp";
            function ping() external pure returns (uint256) { return 1; }
        }
        """
        self.assertEqual(rule_ids(source), [])


class TestUncheckedCallRule(unittest.TestCase):
    def test_bare_call_flagged(self):
        source = """
        contract C {
            function pay(address to, uint256 amount) external {
                payable(to).call{value: amount}("");
            }
        }
        """
        self.assertIn("SCS004", rule_ids(source))

    def test_bare_send_flagged(self):
        source = """
        contract C {
            function pay(address to, uint256 amount) external {
                payable(to).send(amount);
            }
        }
        """
        self.assertIn("SCS004", rule_ids(source))

    def test_call_inside_if_block_is_still_unchecked(self):
        # Regression: a wrapping `if` is control flow, not a result check.
        source = """
        contract C {
            function pay(address to, uint256 amount, bool go) external {
                if (go) {
                    payable(to).call{value: amount}("");
                }
            }
        }
        """
        self.assertIn("SCS004", rule_ids(source))

    def test_checked_call_is_clean(self):
        source = """
        contract C {
            function pay(address to, uint256 amount) external {
                (bool ok, ) = payable(to).call{value: amount}("");
                require(ok, "payment failed");
            }
        }
        """
        self.assertNotIn("SCS004", rule_ids(source))

    def test_assigned_but_never_checked_is_flagged(self):
        source = """
        contract C {
            function pay(address to, uint256 amount) external {
                bool ok = payable(to).send(amount);
            }
        }
        """
        self.assertIn("SCS004", rule_ids(source))


class TestTimestampRule(unittest.TestCase):
    def test_timestamp_randomness_is_medium(self):
        source = """
        contract C {
            function draw() external view returns (uint256) {
                return uint256(keccak256(abi.encodePacked(block.timestamp))) % 10;
            }
        }
        """
        findings = scan_text(source, "Test.sol")
        timestamp = [f for f in findings if f.rule_id == "SCS005"]
        self.assertEqual(len(timestamp), 1)
        self.assertEqual(timestamp[0].severity, "medium")

    def test_exact_equality_is_medium(self):
        source = """
        contract C {
            uint256 public deadline;
            function refund() external {
                require(block.timestamp == deadline, "not yet");
            }
        }
        """
        findings = scan_text(source, "Test.sol")
        timestamp = [f for f in findings if f.rule_id == "SCS005"]
        self.assertEqual(timestamp[0].severity, "medium")

    def test_deadline_comparison_is_info(self):
        source = """
        contract C {
            uint256 public deadline;
            function refund() external {
                require(block.timestamp >= deadline, "not yet");
            }
        }
        """
        findings = scan_text(source, "Test.sol")
        timestamp = [f for f in findings if f.rule_id == "SCS005"]
        self.assertEqual(timestamp[0].severity, "info")


class TestBundledContracts(unittest.TestCase):
    def test_vulnerable_contracts_trigger_every_rule(self):
        _, findings = scan_paths([ROOT / "contracts" / "vulnerable"])
        self.assertEqual(
            {f.rule_id for f in findings},
            {"SCS001", "SCS002", "SCS003", "SCS004", "SCS005"},
        )
        self.assertTrue(any(f.severity == "high" for f in findings))

    def test_secure_contracts_have_no_high_or_medium_findings(self):
        _, findings = scan_paths([ROOT / "contracts" / "secure"])
        serious = [f for f in findings if f.severity in ("high", "medium")]
        self.assertEqual(serious, [])
        # The only expected note is the info-level deadline review in
        # SecureEscrow; anything else means a regression in either the
        # contracts or the analyzer.
        self.assertTrue(
            all(f.rule_id == "SCS005" and f.severity == "info" for f in findings)
        )


class TestReports(unittest.TestCase):
    def setUp(self):
        self.files, self.findings = scan_paths(
            [ROOT / "contracts" / "vulnerable"]
        )

    def test_json_report_structure(self):
        report = json.loads(render_json(self.files, self.findings))
        self.assertEqual(report["summary"]["files_scanned"], 3)
        self.assertEqual(
            report["summary"]["total_findings"], len(self.findings)
        )
        self.assertIn("disclaimer", report)
        first = report["findings"][0]
        for key in ("rule_id", "severity", "file", "line", "message",
                    "recommendation"):
            self.assertIn(key, first)

    def test_markdown_report_mentions_findings_and_disclaimer(self):
        markdown = render_markdown(self.files, self.findings)
        self.assertIn("Educational heuristic scan only", markdown)
        self.assertIn("SCS001", markdown)
        self.assertIn("Summary by severity", markdown)


if __name__ == "__main__":
    unittest.main()
