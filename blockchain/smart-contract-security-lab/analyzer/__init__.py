"""Educational static analyzer for classic Solidity anti-patterns."""

from .constants import (
    ANALYSIS_PROTOCOL,
    ANALYZER_PROTOCOL_VERSION,
    PROTOCOL_UPGRADE_FREQUENCY,
    RULESET_VERSION,
)

__version__ = ANALYZER_PROTOCOL_VERSION

from .engine import scan_file, scan_paths, scan_text  # noqa: E402,F401
from .models import Finding, Rule  # noqa: E402,F401
from .rules import RULES  # noqa: E402,F401
