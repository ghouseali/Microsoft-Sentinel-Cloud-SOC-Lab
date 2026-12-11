# Data connectors. Azure Activity and Entra ID are wired up with diagnostic
# settings, which is how the current Sentinel connectors work under the hood.

resource "azurerm_monitor_diagnostic_setting" "activity_log" {
  name                       = "to-${azurerm_log_analytics_workspace.soc.name}"
  target_resource_id         = data.azurerm_subscription.current.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.soc.id

  dynamic "enabled_log" {
    for_each = ["Administrative", "Security", "Policy", "Alert"]
    content {
      category = enabled_log.value
    }
  }
}

resource "azurerm_monitor_aad_diagnostic_setting" "entra_id" {
  count                      = var.enable_entra_id_logs ? 1 : 0
  name                       = "to-${azurerm_log_analytics_workspace.soc.name}"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.soc.id

  dynamic "enabled_log" {
    for_each = ["SignInLogs", "AuditLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs"]
    content {
      category = enabled_log.value
    }
  }
}

# Key Vault audit events, so secret reads by the playbooks are visible too.
resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  name                       = "to-${azurerm_log_analytics_workspace.soc.name}"
  target_resource_id         = azurerm_key_vault.soc.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.soc.id

  enabled_log {
    category_group = "audit"
  }
}
