"""Shared helpers: load detections and talk to a Kusto engine."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ANALYTICS_DIR = ROOT / "detections" / "analytics"
HUNTING_DIR = ROOT / "detections" / "hunting"
SCHEMAS_DIR = ROOT / "tests" / "schemas"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
DOCS_DIR = ROOT / "docs"

# Tactic names accepted by the Microsoft Sentinel alert rule API.
SENTINEL_TACTICS = [
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery",
    "LateralMovement", "Collection", "Exfiltration", "CommandAndControl", "Impact",
]

# ATT&CK tactic short names -> Sentinel tactic. ATT&CK v18+ split Defense Evasion
# into Stealth and Defense Impairment; Sentinel still files both as DefenseEvasion.
ATTACK_TO_SENTINEL = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "ResourceDevelopment",
    "initial-access": "InitialAccess",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "PrivilegeEscalation",
    "defense-evasion": "DefenseEvasion",
    "stealth": "DefenseEvasion",
    "defense-impairment": "DefenseEvasion",
    "credential-access": "CredentialAccess",
    "discovery": "Discovery",
    "lateral-movement": "LateralMovement",
    "collection": "Collection",
    "command-and-control": "CommandAndControl",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def analytics_files() -> list[Path]:
    return sorted(ANALYTICS_DIR.glob("*.yaml"))


def hunting_files() -> list[Path]:
    return sorted(HUNTING_DIR.glob("*.yaml"))


def load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class KustoError(RuntimeError):
    pass


class Kusto:
    """Minimal REST client for a Kusto engine such as the Kustainer emulator."""

    def __init__(self, url: str | None = None, db: str = "NetDefaultDB"):
        self.url = (url or os.environ.get("KUSTO_URL", "http://localhost:8080")).rstrip("/")
        self.db = db
        # Never route the local emulator through an HTTP proxy.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _post(self, path: str, csl: str):
        body = json.dumps({"db": self.db, "csl": csl}).encode()
        req = urllib.request.Request(
            self.url + path, data=body, headers={"Content-Type": "application/json"}
        )
        try:
            with self._opener.open(req, timeout=60) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as err:
            detail = err.read().decode(errors="replace")
            try:
                parsed = json.loads(detail)["error"]
                detail = parsed.get("@message") or parsed.get("message") or detail
            except (ValueError, KeyError, TypeError):
                pass
            raise KustoError(detail) from None

    def mgmt(self, csl: str) -> dict:
        return self._post("/v1/rest/mgmt", csl)

    def query(self, csl: str) -> tuple[list[dict], list[str]]:
        """Run a query. Returns (rows as dicts, column names) of the primary result."""
        frames = self._post("/v2/rest/query", csl)
        for frame in frames:
            if frame.get("FrameType") == "DataTable" and frame.get("TableKind") == "PrimaryResult":
                cols = [c["ColumnName"] for c in frame["Columns"]]
                rows = [dict(zip(cols, r)) for r in frame["Rows"]]
                return rows, cols
            if frame.get("FrameType") == "DataSetCompletion" and frame.get("HasErrors"):
                raise KustoError(json.dumps(frame.get("OneApiErrors", frame)))
        return [], []

    def ping(self) -> bool:
        try:
            self.mgmt(".show version")
            return True
        except Exception:  # noqa: BLE001
            return False

    def create_schemas(self) -> list[str]:
        """Create every table and function under tests/schemas. Returns table names."""
        tables = []
        for path in sorted(SCHEMAS_DIR.glob("*.kql")):
            text = "\n".join(
                line for line in path.read_text(encoding="utf-8").splitlines()
                if not line.lstrip().startswith("//")
            )
            for command in (c.strip() for c in text.split("\n\n")):
                if command:
                    self.mgmt(command)
                    if command.startswith(".create-merge table"):
                        tables.append(command.split()[2])
        return tables

    def ingest(self, table: str, rows: list[dict]) -> None:
        if rows:
            payload = json.dumps(rows, separators=(",", ":"))
            self.mgmt(f'.ingest inline into table {table} with (format="multijson") <| {payload}')

    def clear(self, tables: list[str]) -> None:
        for table in tables:
            self.mgmt(f".clear table {table} data")
