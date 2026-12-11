# Every YAML file in detections/analytics becomes a Sentinel scheduled rule.
# The YAML is the single source of truth: the same files are unit tested in CI.

locals {
  rule_files = fileset("${path.module}/../detections/analytics", "*.yaml")
  all_rules = {
    for f in local.rule_files :
    trimsuffix(f, ".yaml") => yamldecode(file("${path.module}/../detections/analytics/${f}"))
  }

  # Skip rules whose data source is switched off. Sentinel rejects a rule whose
  # query references a table that receives no data.
  enabled_connectors = concat(["AzureActivity"], var.enable_entra_id_logs ? ["AzureActiveDirectory"] : [])
  rules = {
    for name, rule in local.all_rules : name => rule
    if alltrue([for c in rule.requiredDataConnectors : contains(local.enabled_connectors, c.connectorId)])
  }

  trigger_operators = { gt = "GreaterThan", lt = "LessThan", eq = "Equal", ne = "NotEqual" }

  # ATT&CK v18+ moved Impair Defenses (T1562) to new IDs. Sentinel's ATT&CK
  # catalogue may still only know the old parent IDs, so map them on the way in.
  sentinel_technique_alias = {
    T1685 = "T1562"
    T1686 = "T1562"
  }
}

# "15m" -> "PT15M", "1d" -> "P1D"
locals {
  iso_duration = {
    for name, rule in local.rules : name => {
      frequency = endswith(rule.queryFrequency, "d") ? "P${upper(rule.queryFrequency)}" : "PT${upper(rule.queryFrequency)}"
      period    = endswith(rule.queryPeriod, "d") ? "P${upper(rule.queryPeriod)}" : "PT${upper(rule.queryPeriod)}"
    }
  }
}

resource "azurerm_sentinel_alert_rule_scheduled" "rule" {
  for_each = local.rules

  name                       = each.value.id
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.soc.workspace_id
  display_name               = each.value.name
  description                = trimspace(each.value.description)
  severity                   = each.value.severity
  enabled                    = var.analytics_rules_enabled
  query                      = each.value.query
  query_frequency            = local.iso_duration[each.key].frequency
  query_period               = local.iso_duration[each.key].period
  trigger_operator           = local.trigger_operators[each.value.triggerOperator]
  trigger_threshold          = each.value.triggerThreshold
  tactics                    = each.value.tactics
  techniques = distinct([
    for t in each.value.relevantTechniques :
    lookup(local.sentinel_technique_alias, split(".", t)[0], split(".", t)[0])
  ])
  custom_details = try(each.value.customDetails, null)

  event_grouping {
    aggregation_method = "AlertPerResult"
  }

  incident {
    create_incident_enabled = true
    grouping {
      enabled                 = true
      lookback_duration       = "PT5H"
      entity_matching_method  = "AllEntities"
      reopen_closed_incidents = false
    }
  }

  dynamic "entity_mapping" {
    for_each = each.value.entityMappings
    content {
      entity_type = entity_mapping.value.entityType
      dynamic "field_mapping" {
        for_each = entity_mapping.value.fieldMappings
        content {
          identifier  = field_mapping.value.identifier
          column_name = field_mapping.value.columnName
        }
      }
    }
  }

  dynamic "alert_details_override" {
    for_each = can(each.value.alertDetailsOverride) ? [each.value.alertDetailsOverride] : []
    content {
      display_name_format  = try(alert_details_override.value.alertDisplayNameFormat, null)
      description_format   = try(alert_details_override.value.alertDescriptionFormat, null)
      severity_column_name = try(alert_details_override.value.alertSeverityColumnName, null)
    }
  }

  # Rules that read a watchlist must wait for it to exist.
  depends_on = [azurerm_sentinel_watchlist.high_value, azurerm_sentinel_watchlist_item.high_value]
}
