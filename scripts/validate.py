"""Static checks for analytics and hunting rules (no Kusto engine needed).

Checks the fields Sentinel needs, house style, unique IDs, and that every
ATT&CK technique exists in the current ATT&CK release, is not revoked, and
belongs to one of the tactics the rule declares.
"""
from __future__ import annotations

import re
import sys
import uuid

from common import (ATTACK_TO_SENTINEL, FIXTURES_DIR, SENTINEL_TACTICS, analytics_files,
                    hunting_files, load_yaml)

REQUIRED = ["id", "name", "description", "severity", "requiredDataConnectors", "queryFrequency",
            "queryPeriod", "triggerOperator", "triggerThreshold", "tactics", "relevantTechniques",
            "query", "entityMappings", "version"]
HUNTING_REQUIRED = ["id", "name", "description", "requiredDataConnectors", "tactics",
                    "relevantTechniques", "query", "version"]
SEVERITIES = {"Informational", "Low", "Medium", "High"}
OPERATORS = {"gt", "lt", "eq", "ne"}
ENTITY_TYPES = {"Account", "Host", "IP", "URL", "AzureResource", "CloudApplication", "DNS",
                "File", "FileHash", "Process", "RegistryKey", "MailMessage", "Mailbox"}
DURATION = re.compile(r"^\d+[mhd]$")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
STEM = re.compile(r"^[a-z0-9_]+$")


def minutes(text: str) -> int:
    value, unit = int(text[:-1]), text[-1]
    return value * {"m": 1, "h": 60, "d": 1440}[unit]


def check_attack(rule: dict, errors: list[str]) -> None:
    try:
        import attack  # downloads ATT&CK STIX on first use
        known = attack.techniques()
    except Exception as exc:  # noqa: BLE001
        errors.append(f"could not load ATT&CK data: {exc}")
        return
    declared = set(rule.get("tactics", []))
    for tech in rule.get("relevantTechniques", []):
        info = known.get(tech)
        if info is None:
            errors.append(f"{tech} is not an ATT&CK technique")
            continue
        if info["deprecated"]:
            errors.append(f"{tech} ({info['name']}) is revoked or deprecated in ATT&CK")
        sentinel = {ATTACK_TO_SENTINEL.get(t) for t in info["tactics"]}
        if not sentinel & declared:
            errors.append(f"{tech} belongs to {sorted(info['tactics'])}, none of which is in tactics")


def check_common(path, rule: dict, required: list[str], errors: list[str], ids: dict) -> None:
    for key in required:
        if key not in rule or rule[key] in (None, "", []):
            errors.append(f"missing {key}")
    if not STEM.match(path.stem):
        errors.append("file name must be snake_case")
    try:
        uuid.UUID(str(rule.get("id")))
    except ValueError:
        errors.append("id must be a UUID")
    if rule.get("id") in ids:
        errors.append(f"duplicate id with {ids[rule['id']]}")
    ids[rule.get("id")] = path.name
    for tactic in rule.get("tactics", []):
        if tactic not in SENTINEL_TACTICS:
            errors.append(f"unknown Sentinel tactic {tactic}")
    for tech in rule.get("relevantTechniques", []):
        if not TECHNIQUE.match(tech):
            errors.append(f"bad technique id {tech}")
    if not re.match(r"^\d+\.\d+\.\d+$", str(rule.get("version", ""))):
        errors.append("version must be semver, e.g. 1.0.0")
    check_attack(rule, errors)


def check_analytics(path, rule: dict, errors: list[str]) -> None:
    if rule.get("severity") not in SEVERITIES:
        errors.append(f"severity must be one of {sorted(SEVERITIES)}")
    if rule.get("triggerOperator") not in OPERATORS:
        errors.append(f"triggerOperator must be one of {sorted(OPERATORS)}")
    for key in ("queryFrequency", "queryPeriod"):
        if not DURATION.match(str(rule.get(key, ""))):
            errors.append(f"{key} must look like 15m, 1h or 1d")
    if not errors:
        freq, period = minutes(rule["queryFrequency"]), minutes(rule["queryPeriod"])
        if not 5 <= freq <= 14 * 1440:
            errors.append("queryFrequency must be between 5m and 14d")
        if not 5 <= period <= 14 * 1440:
            errors.append("queryPeriod must be between 5m and 14d")
        if period < freq:
            errors.append("queryPeriod shorter than queryFrequency leaves gaps between runs")
    for mapping in rule.get("entityMappings", []):
        if mapping.get("entityType") not in ENTITY_TYPES:
            errors.append(f"unknown entityType {mapping.get('entityType')}")
    if len(rule.get("entityMappings", [])) > 10:
        errors.append("Sentinel allows at most 10 entity mappings")
    if len(rule.get("customDetails") or {}) > 20:
        errors.append("Sentinel allows at most 20 custom details")
    if not rule.get("falsePositives"):
        errors.append("document known falsePositives")
    if not (FIXTURES_DIR / f"{path.stem}.yaml").exists():
        errors.append("no test fixture in tests/fixtures/")


def main() -> int:
    failed = 0
    ids: dict = {}
    for kind, files, required in (("analytics", analytics_files(), REQUIRED),
                                  ("hunting", hunting_files(), HUNTING_REQUIRED)):
        for path in files:
            rule = load_yaml(path)
            errors: list[str] = []
            check_common(path, rule, required, errors, ids)
            if kind == "analytics":
                check_analytics(path, rule, errors)
            status = "FAIL" if errors else "ok"
            print(f"{status:4} {kind}/{path.name}")
            for err in errors:
                print(f"       - {err}")
            failed += bool(errors)
    print(f"\n{len(ids)} rules checked, {failed} with problems")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
