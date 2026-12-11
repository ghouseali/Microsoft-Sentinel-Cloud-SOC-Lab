"""Run every analytics rule against its fixtures in a real Kusto engine."""
from __future__ import annotations

import pytest

from common import FIXTURES_DIR, analytics_files, hunting_files, load_yaml
from harness import build_rows, required_columns

RULES = analytics_files()


def _cases():
    for path in RULES:
        fixture = FIXTURES_DIR / f"{path.stem}.yaml"
        if not fixture.exists():
            continue
        for case in load_yaml(fixture)["cases"]:
            yield pytest.param(path, case, id=f"{path.stem}::{case['name']}")


@pytest.mark.parametrize("path", RULES, ids=[p.stem for p in RULES])
def test_every_rule_has_true_and_false_positive_cases(path):
    fixture = FIXTURES_DIR / f"{path.stem}.yaml"
    assert fixture.exists(), f"missing {fixture.relative_to(FIXTURES_DIR.parent.parent)}"
    expects = [c["expect"] for c in load_yaml(fixture)["cases"]]
    assert any(e > 0 for e in expects), "needs at least one case that fires"
    assert any(e == 0 for e in expects), "needs at least one benign case that stays quiet"


@pytest.mark.parametrize("path,case", list(_cases()))
def test_rule_case(kusto, path, case):
    rule = load_yaml(path)
    kusto.clear(kusto.tables)
    for table, rows in build_rows(case["events"]).items():
        kusto.ingest(table, rows)

    rows, columns = kusto.query(rule["query"])

    assert len(rows) == case["expect"], (
        f"expected {case['expect']} alert(s), got {len(rows)}: {rows[:3]}"
    )
    missing = required_columns(rule) - set(columns)
    assert not missing, f"entity mapping / custom detail columns missing from output: {missing}"
    if rows:
        for column, expected in (case.get("assert") or {}).items():
            assert rows[0][column] == expected, f"{column}: {rows[0][column]!r} != {expected!r}"
        # Sentinel drops empty entities, but an alert with no entity at all cannot be
        # correlated into incidents or handed to playbooks.
        values = [
            rows[0][f["columnName"]]
            for mapping in rule.get("entityMappings", [])
            for f in mapping["fieldMappings"]
        ]
        assert any(v not in (None, "") for v in values), "alert would have no entities"


@pytest.mark.parametrize("path", hunting_files(), ids=[p.stem for p in hunting_files()])
def test_hunting_query_compiles(kusto, path):
    """Hunting queries have no fixtures; they must at least parse and bind to the schemas."""
    kusto.clear(kusto.tables)
    kusto.query(load_yaml(path)["query"])
