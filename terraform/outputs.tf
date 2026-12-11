output "resource_group" {
  value = azurerm_resource_group.soc.name
}

output "workspace_id" {
  description = "Log Analytics workspace resource ID."
  value       = azurerm_log_analytics_workspace.soc.id
}

output "workspace_customer_id" {
  description = "Workspace ID used by agents and the Logs API."
  value       = azurerm_log_analytics_workspace.soc.workspace_id
}

output "analytics_rules" {
  description = "Deployed analytics rules by file name."
  value       = { for k, r in azurerm_sentinel_alert_rule_scheduled.rule : k => r.display_name }
}

output "playbooks" {
  description = "Deployed playbooks (Logic Apps) by key."
  value       = local.playbook_ids
}

output "key_vault_uri" {
  value = azurerm_key_vault.soc.vault_uri
}

output "defender_portal" {
  description = "Microsoft Sentinel is managed in the Defender portal."
  value       = "https://security.microsoft.com/sentinel?tid=${data.azurerm_client_config.current.tenant_id}"
}
