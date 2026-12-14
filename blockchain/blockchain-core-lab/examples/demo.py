"""Run the demo from a checkout without installing the package.

    python examples/demo.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blockchain_core_lab.cli import run_demo  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run_demo())
