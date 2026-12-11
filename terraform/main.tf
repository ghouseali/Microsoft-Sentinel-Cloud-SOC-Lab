data "azurerm_client_config" "current" {}

data "azurerm_subscription" "current" {}

locals {
  suffix = substr(sha1(data.azurerm_subscription.current.id), 0, 6)
}

resource "azurerm_resource_group" "soc" {
  name     = "rg-${var.prefix}-sentinel"
  location = var.location
  tags     = var.tags
}

# --- Log Analytics + Microsoft Sentinel ------------------------------------

resource "azurerm_log_analytics_workspace" "soc" {
  name                = "log-${var.prefix}-sentinel"
  location            = azurerm_resource_group.soc.location
  resource_group_name = azurerm_resource_group.soc.name
  sku                 = "PerGB2018"
  retention_in_days   = var.retention_in_days
  daily_quota_gb      = var.daily_quota_gb
  # Force Entra ID auth for ingestion and queries; no shared keys.
  local_authentication_enabled = false
  tags                         = var.tags
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "soc" {
  workspace_id = azurerm_log_analytics_workspace.soc.id
}

# --- Cost guardrail ----------------------------------------------------------

resource "azurerm_consumption_budget_resource_group" "soc" {
  count             = length(var.budget_contact_emails) > 0 ? 1 : 0
  name              = "budget-${var.prefix}-sentinel"
  resource_group_id = azurerm_resource_group.soc.id
  amount            = var.budget_amount
  time_grain        = "Monthly"

  time_period {
    start_date = formatdate("YYYY-MM-01'T'00:00:00Z", plantimestamp())
  }

  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      enabled        = true
      threshold      = notification.value
      operator       = "GreaterThanOrEqualTo"
      threshold_type = notification.value == 100 ? "Forecasted" : "Actual"
      contact_emails = var.budget_contact_emails
    }
  }

  lifecycle {
    ignore_changes = [time_period] # start date is fixed at creation
  }
}

# --- Key Vault for playbook secrets ----------------------------------------

# Documented risk acceptances for a lab (a production build would change these):
resource "azurerm_key_vault" "soc" {
  #checkov:skip=CKV_AZURE_109:Consumption Logic Apps are not trusted services, so the vault firewall would block the playbook. Access is RBAC-only with one secret.
  #checkov:skip=CKV_AZURE_189:Same reason. Production: Logic Apps Standard with VNet integration and a private endpoint.
  #checkov:skip=CKV2_AZURE_32:Private endpoint needs a VNet, which this lab does not deploy.
  #checkov:skip=CKV_AZURE_110:Purge protection would block `terraform destroy` for 7+ days. Enable it outside a lab.
  #checkov:skip=CKV_AZURE_42:Soft delete is on (7 days); this check also requires purge protection.
  name                       = "kv-${var.prefix}-${local.suffix}"
  location                   = azurerm_resource_group.soc.location
  resource_group_name        = azurerm_resource_group.soc.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  rbac_authorization_enabled = true
  purge_protection_enabled   = false # lab: allow clean teardown
  soft_delete_retention_days = 7
  tags                       = var.tags
}

resource "azurerm_role_assignment" "deployer_kv_secrets" {
  scope                = azurerm_key_vault.soc.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = data.azurerm_client_config.current.object_id
}

resource "azurerm_key_vault_secret" "abuseipdb" {
  count        = var.enable_ip_enrichment ? 1 : 0
  name         = "abuseipdb-api-key"
  key_vault_id = azurerm_key_vault.soc.id
  # Write-only: the key is sent to Key Vault but never stored in Terraform state.
  value_wo         = var.abuseipdb_api_key
  value_wo_version = 1
  content_type     = "AbuseIPDB API key"

  depends_on = [azurerm_role_assignment.deployer_kv_secrets]
}
