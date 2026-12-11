# Microsoft Sentinel Cloud SOC Lab

[![SOC Lab CI](https://github.com/ghouseali/Microsoft-Sentinel-Cloud-SOC-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/ghouseali/Microsoft-Sentinel-Cloud-SOC-Lab/actions/workflows/ci.yml)
![Analytics rules](https://img.shields.io/badge/analytics%20rules-13-blue)
![KQL tests](https://img.shields.io/badge/KQL%20test%20cases-48-brightgreen)
![ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v20-red)
![Terraform](https://img.shields.io/badge/Terraform-azurerm%205.x-7B42BC)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A complete cloud SOC on **Microsoft Sentinel**, built entirely as code: Terraform
deploys the workspace, data connectors, detections, watchlists, automation rules
and response playbooks, and every KQL detection is **tested in CI against a real
Kusto engine** before it ships.

The detections focus on what attackers actually do in Microsoft clouds:
password spray and MFA fatigue against Entra ID, privilege escalation through
roles and app credentials, turning off logging, and destroying resources.

> Companion project: [Sigma Detection Engineering Lab](https://github.com/ghouseali/Sigma-Detection-Engineering-Lab)
> covers endpoint detections written once in Sigma and compiled to Splunk, Sentinel
> and Defender XDR. This lab covers the cloud and identity side, natively in KQL.

## Highlights

- **One `terraform apply` builds the SOC.** Log Analytics + Sentinel, Azure Activity
  and Entra ID connectors, 13 analytics rules, a watchlist, 5 automation rules and
  3 Logic App playbooks, with least-privilege managed identities throughout.
- **13 analytics rules + 3 hunting queries** for Entra ID and the Azure control
  plane, covering **11 ATT&CK techniques in 7 tactics** ([coverage](docs/COVERAGE.md)).
- **Detections tested like code.** CI starts Microsoft's Kusto emulator, loads the
  real table schemas, ingests true-positive and benign events for each rule, runs
  the rule's query and checks the alert count, entity mappings and custom details.
  48 test cases, including the false positives each rule must ignore.
- **Automated response with guardrails.** MFA fatigue that ends in an approval and
  impossible travel trigger a playbook that revokes the user's sessions through
  Microsoft Graph. Every incident gets AbuseIPDB enrichment, identity incidents get
  a triage task list, and High severity incidents are posted to Teams or Slack.
- **Secure by default.** No secrets in code or Terraform state (write-only
  attributes and Key Vault), workspace local auth disabled, Checkov scan in CI with
  documented risk acceptances.
- **Cost guardrails.** Daily ingestion cap, 90-day retention (included with
  Sentinel) and an optional monthly budget with email alerts.
- **Current with ATT&CK v20.** Uses the new *Defense Impairment* IDs (T1685.002,
  T1686.001) and fails CI if a tagged technique is revoked. Terraform maps the new
  IDs to the ones Sentinel's ATT&CK catalogue accepts.

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        A[Azure Activity log]
        B[Entra ID sign-in<br/>and audit logs]
        K[Key Vault audit]
    end
    subgraph Sentinel["Microsoft Sentinel (Log Analytics)"]
        R[13 scheduled<br/>analytics rules]
        W[(HighValueAccounts<br/>watchlist)]
        I[Incidents]
        AR[Automation rules]
    end
    subgraph Playbooks["Logic Apps (managed identity)"]
        P1[Revoke Entra ID<br/>sessions]
        P2[AbuseIPDB<br/>enrichment]
        P3[Notify Teams<br/>or Slack]
    end
    A & B & K -->|diagnostic settings| R
    W --> R
    R --> I --> AR
    AR -->|triage tasks| I
    AR --> P1 & P2 & P3
    P1 -->|Microsoft Graph| G[Entra ID]
    P2 -->|Key Vault secret| V[AbuseIPDB API]
    P1 & P2 & P3 -->|comments and tags| I
```

### Detection-as-code pipeline

```mermaid
flowchart LR
    Y[Rule YAML<br/>detections/] --> V[validate.py<br/>schema + ATT&CK v20]
    Y --> T[pytest + Kustainer<br/>TP and FP fixtures]
    Y --> C[coverage.py<br/>docs + Navigator layer]
    V & T --> M[merge to main]
    M --> TF[terraform apply<br/>rules deployed from the same YAML]
```

The YAML in `detections/` is the single source of truth. Terraform reads the
same files that CI tests, so what is deployed is exactly what was tested.

## Detections

| Rule | Data | ATT&CK | Severity |
|---|---|---|---|
| [Password spray from a single IP](detections/analytics/signin_password_spray.yaml) | SigninLogs | T1110.003 | Medium |
| [MFA fatigue (push bombing)](detections/analytics/signin_mfa_fatigue.yaml) | SigninLogs | T1621 | Medium, High if approved |
| [Impossible travel](detections/analytics/signin_impossible_travel.yaml) | SigninLogs | T1078.004 | Medium |
| [Legacy authentication success](detections/analytics/signin_legacy_auth_success.yaml) | SigninLogs | T1078.004 | Medium |
| [Break-glass account sign-in](detections/analytics/signin_break_glass_account.yaml) | SigninLogs + watchlist | T1078.004 | High |
| [Privileged Entra ID role assigned outside PIM](detections/analytics/audit_privileged_role_assigned.yaml) | AuditLogs | T1098.003 | High |
| [Secret or certificate added to an app](detections/analytics/audit_app_credential_added.yaml) | AuditLogs | T1098.001 | Medium |
| [Conditional Access policy deleted or disabled](detections/analytics/audit_conditional_access_tampered.yaml) | AuditLogs | T1556.009 | High |
| [Diagnostic setting deleted](detections/analytics/activity_diagnostic_settings_deleted.yaml) | AzureActivity | T1685.002 | High |
| [NSG opens a management port to the internet](detections/analytics/activity_nsg_management_port_open.yaml) | AzureActivity | T1686.001 | Medium |
| [VM Run Command executed](detections/analytics/activity_vm_run_command.yaml) | AzureActivity | T1651 | Medium |
| [Owner or User Access Administrator assigned](detections/analytics/activity_privileged_rbac_assignment.yaml) | AzureActivity | T1098.003 | High |
| [Mass deletion of Azure resources](detections/analytics/activity_mass_resource_deletion.yaml) | AzureActivity | T1485 | High |

Hunting queries: [rare user agents](detections/hunting/hunt_rare_user_agent_signins.yaml),
[first-time Azure operations per caller](detections/hunting/hunt_first_time_azure_operations.yaml),
[risky OAuth consent grants](detections/hunting/hunt_oauth_consent_grants.yaml).

### Example: impossible travel without a P2 licence

Entra ID Protection's risk detections need a P2 licence. This rule computes the
same signal in KQL from the sign-in coordinates:

```kql
SigninLogs
| where ResultType == "0"
| extend Lat = todouble(LocationDetails.geoCoordinates.latitude),
         Lon = todouble(LocationDetails.geoCoordinates.longitude)
| sort by UserPrincipalName asc, TimeGenerated asc
| extend PrevUser = prev(UserPrincipalName), PrevTime = prev(TimeGenerated),
         PrevLat = prev(Lat), PrevLon = prev(Lon), PrevIP = prev(IPAddress)
| where UserPrincipalName == PrevUser and IPAddress != PrevIP
| extend DistanceKm = geo_distance_2points(PrevLon, PrevLat, Lon, Lat) / 1000.0
| extend SpeedKmh = DistanceKm / (datetime_diff("second", TimeGenerated, PrevTime) / 3600.0)
| where DistanceKm >= 500 and SpeedKmh > 900
```

Its tests check that Amsterdam to Sydney in 40 minutes fires, and that
Amsterdam to Rotterdam, Amsterdam to Toronto 20 hours later, two different users,
and a failed far-away sign-in all stay quiet ([fixture](tests/fixtures/signin_impossible_travel.yaml)).

## How the KQL tests work

```yaml
# tests/fixtures/signin_password_spray.yaml
- name: 12 accounts fail from one IP, then one succeeds
  expect: 1
  events:
    - table: SigninLogs
      ago: 40m
      repeat: 12
      row: {UserPrincipalName: "user{i}@contoso.com", IPAddress: "203.0.113.50", ResultType: "50126"}
    - table: SigninLogs
      ago: 10m
      row: {UserPrincipalName: "user7@contoso.com", IPAddress: "203.0.113.50", ResultType: "0"}
  assert: {FailedUsers: 12, SuccessCount: 1}
```

1. CI starts [Kustainer](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview),
   Microsoft's Azure Data Explorer emulator, as a service container.
2. [`tests/schemas/`](tests/schemas) creates `SigninLogs`, `AuditLogs` and
   `AzureActivity` with the documented Azure Monitor column names and types, plus a
   stand-in for Sentinel's `_GetWatchlist()`. A query that uses a column that does
   not exist fails, just as it would in Sentinel.
3. For each case the events are ingested with timestamps relative to now, the
   rule's query runs, and the test checks the number of alerts, the values in
   `assert`, and that every column used by entity mappings, custom details and
   dynamic alert names is present.
4. Every rule must have at least one case that fires and one benign case that does not.

## Deploy it

New to Azure? Follow the [step-by-step guide for a free Azure account](docs/DEPLOY_GUIDE.md),
which covers costs, installation, simulations, screenshots and teardown.

You need an Azure subscription (the [free account](https://azure.microsoft.com/free/) works),
Terraform 1.11+ and the Azure CLI. Entra ID sign-in logs need a P1 or P2 licence.
Without one, set `enable_entra_id_logs = false`: Terraform then deploys only the
Azure Activity rules and skips the identity rules and automation.

```bash
az login
cd terraform
cp terraform.tfvars.example terraform.tfvars   # set subscription_id, emails, break-glass UPN
terraform init
terraform apply
# optional enrichment: TF_VAR_abuseipdb_api_key=... terraform apply -var enable_ip_enrichment=true
```

Then open the Defender portal (`terraform output defender_portal`), and run the
[attack simulations](simulate/README.md) to see incidents, tasks and playbook comments appear.
Tear everything down with `terraform destroy`.

**Permissions:** Owner on the subscription (role assignments), and Privileged Role
Administrator or Global Administrator in Entra ID to grant the containment
playbook its Graph permission and to enable Entra ID diagnostic settings.

**Cost:** Sentinel's free trial covers 10 GB per day for the first 31 days, and
Azure Activity data is always free. A lab tenant produces far less than 1 GB a
day; the daily cap stops surprises. Logic App runs cost fractions of a cent.

> Microsoft is moving Sentinel management into the Defender portal; the Azure
> portal experience is retired on 31 March 2027. Everything here is deployed
> through the APIs, so it works with both.

## Run the tests locally

```bash
pip install -r requirements.txt
make kusto       # starts the Kusto emulator in Docker on localhost:8080
make validate    # schema, style and ATT&CK checks
make test        # 82 tests: KQL rules against fixtures + playbook checks
make tf-check    # terraform fmt + validate
```

## Repository layout

```
detections/analytics/   13 scheduled rules (Sentinel YAML format)
detections/hunting/     3 hunting queries
tests/schemas/          table schemas for the Kusto emulator
tests/fixtures/         true and false positive events per rule
playbooks/              Logic App ARM templates (managed identity)
terraform/              workspace, connectors, rules, watchlist, automation, playbooks
simulate/               safe attack simulations for a lab subscription
scripts/                validation and coverage generation
docs/                   ATT&CK coverage and Navigator layer
```

## Roadmap

- Defender XDR connector and correlation of endpoint alerts with identity incidents
- Workbook for SOC metrics (MTTA, MTTR, incidents by rule)
- Sentinel data lake tier for long-term, low-cost retention of high-volume logs
- NRT (near-real-time) versions of the break-glass and diagnostic setting rules

## About

Built by Muhammad Ghouse Ali, SOC analyst (L2) with hands-on experience in
QRadar, Splunk, XSOAR and EDR, extending that work to Microsoft Sentinel, KQL
and cloud security automation.

Licensed under [MIT](LICENSE).
