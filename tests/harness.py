"""Turn fixture files into log rows and check rule output against expectations.

A fixture file (tests/fixtures/<rule file stem>.yaml) holds test cases:

    cases:
      - name: spray from one IP fires
        expect: 1                  # number of result rows (alerts) expected
        events:
          - table: SigninLogs
            ago: 20m               # TimeGenerated = now - 20m
            repeat: 12             # optional: emit 12 copies, {i} = 0..11
            row: {UserPrincipalName: "user{i}@contoso.com", ResultType: "50126"}
        assert:                    # optional: expected values in the first row
          FailedUsers: 12
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_DURATION = re.compile(r"^(\d+)([smhd])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def parse_duration(text: str) -> timedelta:
    match = _DURATION.match(str(text).strip())
    if not match:
        raise ValueError(f"bad duration {text!r}, use e.g. 30s, 15m, 2h, 1d")
    return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})


def _substitute(value, i: int):
    if isinstance(value, str):
        return value.replace("{i}", str(i))
    if isinstance(value, list):
        return [_substitute(v, i) for v in value]
    if isinstance(value, dict):
        return {k: _substitute(v, i) for k, v in value.items()}
    return value


def build_rows(events: list[dict], now: datetime | None = None) -> dict[str, list[dict]]:
    """Expand fixture events into {table: [rows]} with absolute timestamps."""
    now = now or datetime.now(timezone.utc)
    out: dict[str, list[dict]] = {}
    for event in events:
        table = event["table"]
        base = now - parse_duration(event.get("ago", "5m"))
        step = parse_duration(event.get("step", "1s"))
        for i in range(int(event.get("repeat", 1))):
            row = _substitute(dict(event.get("row", {})), i)
            if table != "WatchlistItems":
                row.setdefault("TimeGenerated", (base + i * step).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
                row.setdefault("Type", table)
            out.setdefault(table, []).append(row)
    return out


def placeholders(fmt: str) -> list[str]:
    """Column names used as {{Column}} in an alert name or description format."""
    return re.findall(r"\{\{(\w+)\}\}", fmt or "")


def required_columns(rule: dict) -> set[str]:
    """Every result column the Sentinel rule definition depends on."""
    cols: set[str] = set()
    for mapping in rule.get("entityMappings", []):
        cols.update(f["columnName"] for f in mapping["fieldMappings"])
    cols.update((rule.get("customDetails") or {}).values())
    override = rule.get("alertDetailsOverride") or {}
    cols.update(placeholders(override.get("alertDisplayNameFormat", "")))
    cols.update(placeholders(override.get("alertDescriptionFormat", "")))
    for key in ("alertSeverityColumnName", "alertTacticsColumnName"):
        if override.get(key):
            cols.add(override[key])
    return cols
