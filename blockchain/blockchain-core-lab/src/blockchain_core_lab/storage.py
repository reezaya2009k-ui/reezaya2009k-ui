"""JSON persistence for the chain.

Plain JSON on purpose: you can open the file, change a number, run
``validate`` and watch the chain reject it. That experiment teaches more
than any diagram.
"""

from __future__ import annotations

import json
from pathlib import Path

from .chain import Blockchain, BlockchainError


def save_chain(chain: Blockchain, path: str | Path) -> None:
    Path(path).write_text(
        json.dumps(chain.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def load_chain(path: str | Path, validate: bool = True) -> Blockchain:
    """Load a chain from JSON, refusing tampered data by default."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    chain = Blockchain.from_dict(data)
    if validate:
        ok, errors = chain.validate()
        if not ok:
            raise BlockchainError("stored chain is invalid: " + "; ".join(errors))
    return chain
