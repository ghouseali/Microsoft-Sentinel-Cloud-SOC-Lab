# Playbooks (Logic Apps)

Each folder holds an ARM template (`azuredeploy.json`) for a Microsoft Sentinel
playbook that starts from the **Microsoft Sentinel incident** trigger. Terraform
deploys them (see [`terraform/playbooks.tf`](../terraform/playbooks.tf)), and each
one can also be deployed on its own from the Azure portal with
*Deploy a custom template*.

All playbooks authenticate with a **system-assigned managed identity**. There are
no stored passwords or client secrets, and each identity gets only the role it needs.

| Playbook | What it does | Identity permissions | Started by |
|---|---|---|---|
| [Revoke-EntraIDUserSessions](Revoke-EntraIDUserSessions/azuredeploy.json) | Revokes refresh tokens and session cookies for every account in the incident through Microsoft Graph, comments the result on the incident, tags it `auto-contained`. | Graph `User.RevokeSessions.All` (application), Microsoft Sentinel Responder | MFA fatigue (High) and impossible travel incidents |
| [Enrich-IncidentIP-AbuseIPDB](Enrich-IncidentIP-AbuseIPDB/azuredeploy.json) | Looks up every IP entity in AbuseIPDB, posts an HTML reputation table as a comment, tags the incident `malicious-ip` when a score is 75 or higher. | Key Vault Secrets User on one secret, Microsoft Sentinel Responder | Every new incident |
| [Notify-SOCWebhook](Notify-SOCWebhook/azuredeploy.json) | Posts severity, title, tactics and a link to a Teams (Workflows) or Slack incoming webhook. | Microsoft Sentinel Responder | High severity incidents |

## Design choices

- **Containment is narrow on purpose.** Revoking sessions forces a fresh sign-in
  with MFA, is safe to automate and is easy to undo (the user just signs in again).
  Disabling accounts or resetting passwords stays a human decision, listed as an
  incident task instead.
- **Secrets never touch Terraform state.** The AbuseIPDB key is written to Key Vault
  with a write-only attribute, and the playbook reads it at run time with its
  managed identity. Run history hides the key (`secureData`).
- **Every action is documented on the incident**, so an analyst can see what
  automation already did before picking the incident up.
