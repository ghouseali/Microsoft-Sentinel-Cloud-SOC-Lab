# Automation rules decide which incidents get which response.

locals {
  rule_ids = { for k, r in azurerm_sentinel_alert_rule_scheduled.rule : k => r.id }

  identity_rules = [
    "signin_mfa_fatigue",
    "signin_impossible_travel",
    "signin_password_spray",
    "signin_break_glass_account",
    "signin_legacy_auth_success",
  ]

  # Identity automation only makes sense when Entra ID logs are collected.
  identity_automation = var.enable_entra_id_logs
  containment         = var.enable_entra_id_logs && var.enable_identity_containment
}

# 1. Every incident from an identity rule gets a triage checklist as incident tasks.
resource "azurerm_sentinel_automation_rule" "identity_triage_tasks" {
  count                      = local.identity_automation ? 1 : 0
  name                       = uuidv5("url", "soclab/automation/identity-triage-tasks")
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.soc.workspace_id
  display_name               = "Identity incidents: add triage tasks"
  order                      = 1
  triggers_on                = "Incidents"
  triggers_when              = "Created"

  condition_json = jsonencode([{
    conditionType = "Property"
    conditionProperties = {
      propertyName   = "IncidentRelatedAnalyticRuleIds"
      operator       = "Contains"
      propertyValues = [for r in local.identity_rules : local.rule_ids[r]]
    }
  }])

  action_incident_task {
    order       = 1
    title       = "Confirm the activity with the user"
    description = "Contact the user out of band (phone or Teams call, not email) and ask whether they made these sign-ins or approved the MFA prompts."
  }
  action_incident_task {
    order       = 2
    title       = "Review the user's sign-ins and audit activity"
    description = "Check SigninLogs and AuditLogs for the last 7 days: new MFA methods, new inbox rules, app consents and role changes. Run the hunting queries in detections/hunting."
  }
  action_incident_task {
    order       = 3
    title       = "Contain if confirmed"
    description = "Revoke sessions (the playbook may already have done this), reset the password, remove attacker-registered MFA methods and block the source IPs in Conditional Access."
  }

  action_incident {
    order  = 4
    labels = ["identity"]
  }
}

# 2. MFA fatigue where the user finally approved a prompt: contain right away.
resource "azurerm_sentinel_automation_rule" "contain_mfa_fatigue" {
  count                      = local.containment ? 1 : 0
  name                       = uuidv5("url", "soclab/automation/contain-mfa-fatigue")
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.soc.workspace_id
  display_name               = "MFA fatigue approved: revoke sessions"
  order                      = 2
  triggers_on                = "Incidents"
  triggers_when              = "Created"

  condition_json = jsonencode([
    {
      conditionType = "Property"
      conditionProperties = {
        propertyName   = "IncidentRelatedAnalyticRuleIds"
        operator       = "Contains"
        propertyValues = [local.rule_ids["signin_mfa_fatigue"]]
      }
    },
    {
      conditionType = "Property"
      conditionProperties = {
        propertyName   = "IncidentSeverity"
        operator       = "Equals"
        propertyValues = ["High"]
      }
    },
  ])

  action_playbook {
    order        = 1
    logic_app_id = local.playbook_ids["revoke"]
    tenant_id    = data.azurerm_client_config.current.tenant_id
  }

  action_incident {
    order  = 2
    status = "Active"
    labels = ["auto-contained"]
  }

  depends_on = [azurerm_role_assignment.sentinel_runs_playbooks]
}

# 3. Impossible travel: revoke sessions so a stolen token stops working.
resource "azurerm_sentinel_automation_rule" "contain_impossible_travel" {
  count                      = local.containment ? 1 : 0
  name                       = uuidv5("url", "soclab/automation/contain-impossible-travel")
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.soc.workspace_id
  display_name               = "Impossible travel: revoke sessions"
  order                      = 3
  triggers_on                = "Incidents"
  triggers_when              = "Created"

  condition_json = jsonencode([{
    conditionType = "Property"
    conditionProperties = {
      propertyName   = "IncidentRelatedAnalyticRuleIds"
      operator       = "Contains"
      propertyValues = [local.rule_ids["signin_impossible_travel"]]
    }
  }])

  action_playbook {
    order        = 1
    logic_app_id = local.playbook_ids["revoke"]
    tenant_id    = data.azurerm_client_config.current.tenant_id
  }

  depends_on = [azurerm_role_assignment.sentinel_runs_playbooks]
}

# 4. Enrich every incident's IPs with AbuseIPDB reputation.
resource "azurerm_sentinel_automation_rule" "enrich_ips" {
  count                      = var.enable_ip_enrichment ? 1 : 0
  name                       = uuidv5("url", "soclab/automation/enrich-ips")
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.soc.workspace_id
  display_name               = "All incidents: AbuseIPDB enrichment"
  order                      = 10
  triggers_on                = "Incidents"
  triggers_when              = "Created"

  action_playbook {
    order        = 1
    logic_app_id = local.playbook_ids["enrich"]
    tenant_id    = data.azurerm_client_config.current.tenant_id
  }

  depends_on = [azurerm_role_assignment.sentinel_runs_playbooks]
}

# 5. Tell the SOC channel about High severity incidents.
resource "azurerm_sentinel_automation_rule" "notify_high" {
  count                      = local.notify_enabled ? 1 : 0
  name                       = uuidv5("url", "soclab/automation/notify-high")
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.soc.workspace_id
  display_name               = "High severity: notify SOC channel"
  order                      = 20
  triggers_on                = "Incidents"
  triggers_when              = "Created"

  condition_json = jsonencode([{
    conditionType = "Property"
    conditionProperties = {
      propertyName   = "IncidentSeverity"
      operator       = "Equals"
      propertyValues = ["High"]
    }
  }])

  action_playbook {
    order        = 1
    logic_app_id = local.playbook_ids["notify"]
    tenant_id    = data.azurerm_client_config.current.tenant_id
  }

  depends_on = [azurerm_role_assignment.sentinel_runs_playbooks]
}
