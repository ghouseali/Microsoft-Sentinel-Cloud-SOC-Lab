import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import Kusto  # noqa: E402


@pytest.fixture(scope="session")
def kusto():
    client = Kusto()
    if not client.ping():
        if os.environ.get("KUSTO_REQUIRED"):
            pytest.fail(f"No Kusto engine at {client.url}")
        pytest.skip(f"No Kusto engine at {client.url}. Start one with `make kusto`.")
    tables = client.create_schemas()
    client.tables = tables
    return client
