resource "azurerm_sentinel_watchlist" "high_value" {
  name                       = "HighValueAccounts"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.soc.workspace_id
  display_name               = "High value accounts"
  description                = "Break-glass and privileged accounts that get extra monitoring."
  item_search_key            = "UserPrincipalName"
  labels                     = ["identity", "tier0"]
}

resource "azurerm_sentinel_watchlist_item" "high_value" {
  for_each     = { for a in var.high_value_accounts : lower(a.upn) => a }
  watchlist_id = azurerm_sentinel_watchlist.high_value.id
  properties = {
    UserPrincipalName = each.value.upn
    Role              = each.value.role
  }
}
