"""Educational static analyzer for classic Solidity anti-patterns."""

__version__ = "0.1.0"

from .engine import scan_file, scan_paths, scan_text  # noqa: E402,F401
from .models import Finding, Rule  # noqa: E402,F401
from .rules import RULES  # noqa: E402,F401
