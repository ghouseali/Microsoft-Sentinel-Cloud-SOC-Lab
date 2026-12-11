# Attack simulation

Use these steps to prove the rules fire in a real tenant, then screenshot the
incidents for the README. Only run them in **your own lab subscription and tenant**.

## Azure control plane (scripted)

```powershell
# Windows PowerShell
.\simulate\azure_activity.ps1 -ResourceGroup rg-soclab-sentinel -Scenario all
```

```bash
# macOS / Linux / Git Bash
./simulate/azure_activity.sh rg-soclab-sentinel all
```

The script creates throwaway network security groups in the lab resource group,
triggers the behaviour and deletes them again. Nothing is attached to a VM or
exposed to the internet. Expected incidents, 5 to 20 minutes later:

| Scenario | Rule |
|---|---|
| `nsg-open` | NSG rule opens a management port to the internet |
| `diag-delete` | Azure diagnostic setting deleted (logging disabled) |
| `mass-delete` | Mass deletion of Azure resources by one identity |

## Identity (manual, needs Entra ID P1/P2 sign-in logs)

Create two or three **test users** with no roles. Do not use real accounts.

| Rule | How to trigger it safely |
|---|---|
| MFA fatigue | Register Microsoft Authenticator for a test user. Sign in from a private window and deny the push 5 times, then approve it. Severity becomes High and the containment playbook revokes the user's sessions. |
| Break-glass sign-in | Add a test account to `high_value_accounts` with role `BreakGlass`, apply, then sign in as it once. |
| Impossible travel | Sign in as a test user normally, then again within an hour through a VPN exit in another continent. |
| Privileged role assigned | Assign *Security Administrator* to a test user directly (not through PIM), then remove it. |
| App credential added | Create an app registration and add a client secret to it. |
| Conditional Access tampered | Create a report-only test policy, turn it On, then Off. |

Check the results in the Defender portal under **Incidents**: entities, custom
details, the incident tasks added by automation, and comments left by the playbooks.
