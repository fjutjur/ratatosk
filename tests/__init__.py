"""Ratatosk's standard-library test suite."""

import json
from pathlib import Path


FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))
