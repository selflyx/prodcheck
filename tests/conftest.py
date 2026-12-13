import random
import string
from pathlib import Path

import pytest


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(
        "from openai import OpenAI\nclient = OpenAI()\n"
        "r = client.responses.create(model='snapshot', input='hello')\n",
        encoding="utf-8",
    )
    return tmp_path


# Deterministic test data with realistic entropy. This value has no provider account.
def synthetic_credential(prefix: str = "sk-proj-") -> str:
    return prefix + "".join(random.Random(928318).choices(string.ascii_letters + string.digits, k=48))
