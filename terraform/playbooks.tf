# Playbooks are plain ARM templates under playbooks/ so they can also be deployed
# on their own with "Deploy to Azure". Terraform deploys them and wires up the
# managed identities with least-privilege roles.

locals {
  notify_enabled = nonsensitive(var.soc_webhook_url != "")

  playbook_names = {
    revoke = "Revoke-EntraIDUserSessions"
    enrich = "Enrich-IncidentIP-AbuseIPDB"
    notify = "Notify-SOCWebhook"
  }
  playbook_enabled = {
    revoke = var.enable_identity_containment
    enrich = var.enable_ip_enrichment
    notify = local.notify_enabled
  }
  enabled_playbooks = { for k, name in local.playbook_names : k => name if local.playbook_enabled[k] }

  # Extra template parameters per playbook (kept out of for_each because the
  # webhook URL is sensitive).
  playbook_params = {
    revoke = {}
    enrich = { KeyVaultUri = { value = azurerm_key_vault.soc.vault_uri } }
    notify = { WebhookUrl = { value = var.soc_webhook_url } }
  }
}

resource "azurerm_resource_group_template_deployment" "playbook" {
  for_each            = local.enabled_playbooks
  name                = "playbook-${each.value}"
  resource_group_name = azurerm_resource_group.soc.name
  deployment_mode     = "Incremental"
  template_content    = file("${path.module}/../playbooks/${each.value}/azuredeploy.json")
  parameters_content = jsonencode(merge(
    { PlaybookName = { value = each.value } },
    local.playbook_params[each.key],
  ))
  tags = var.tags
}

locals {
  playbook_outputs = {
    for k, d in azurerm_resource_group_template_deployment.playbook : k => jsondecode(d.output_content)
  }
  playbook_ids        = { for k, o in local.playbook_outputs : k => o.workflowId.value }
  playbook_principals = { for k, o in local.playbook_outputs : k => o.principalId.value }
}

# Every playbook reads and comments on incidents.
resource "azurerm_role_assignment" "playbook_sentinel_responder" {
  for_each             = local.enabled_playbooks
  scope                = azurerm_log_analytics_workspace.soc.id
  role_definition_name = "Microsoft Sentinel Responder"
  principal_id         = local.playbook_principals[each.key]
  principal_type       = "ServicePrincipal"
}

# The enrichment playbook reads one secret from Key Vault.
resource "azurerm_role_assignment" "enrich_kv_secrets_user" {
  count                = var.enable_ip_enrichment ? 1 : 0
  scope                = "${azurerm_key_vault.soc.id}/secrets/abuseipdb-api-key"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = local.playbook_principals["enrich"]
  principal_type       = "ServicePrincipal"
  depends_on           = [azurerm_key_vault_secret.abuseipdb]
}

# The containment playbook may only revoke sessions: no password resets, no
# account disable. That is the smallest Graph permission that does the job.
data "azuread_service_principal" "msgraph" {
  count     = var.enable_identity_containment ? 1 : 0
  client_id = "00000003-0000-0000-c000-000000000000"
}

resource "azuread_app_role_assignment" "revoke_sessions" {
  count               = var.enable_identity_containment ? 1 : 0
  app_role_id         = data.azuread_service_principal.msgraph[0].app_role_ids["User.RevokeSessions.All"]
  principal_object_id = local.playbook_principals["revoke"]
  resource_object_id  = data.azuread_service_principal.msgraph[0].object_id
}

# Sentinel runs playbooks from automation rules as its own first-party app
# ("Azure Security Insights"), which needs this role on the playbooks' group.
# In a brand-new tenant this service principal may not exist yet, so create it
# if needed (use_existing adopts it when it is already there).
resource "azuread_service_principal" "sentinel" {
  client_id    = "98785600-1bb7-4fb9-b9fa-19afe2c8a360"
  use_existing = true
}

resource "azurerm_role_assignment" "sentinel_runs_playbooks" {
  scope                = azurerm_resource_group.soc.id
  role_definition_name = "Microsoft Sentinel Automation Contributor"
  principal_id         = azuread_service_principal.sentinel.object_id
  principal_type       = "ServicePrincipal"
}
