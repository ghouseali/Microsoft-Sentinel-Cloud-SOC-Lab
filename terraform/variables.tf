variable "subscription_id" {
  description = "Azure subscription to deploy the lab into."
  type        = string
}

variable "location" {
  description = "Azure region. West Europe, Australia East and Canada Central all support Sentinel."
  type        = string
  default     = "westeurope"
}

variable "prefix" {
  description = "Short name used in every resource name."
  type        = string
  default     = "soclab"

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{2,11}$", var.prefix))
    error_message = "Use 3-12 lower-case letters and digits, starting with a letter."
  }
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default = {
    project = "microsoft-sentinel-cloud-soc-lab"
    owner   = "soc-lab"
  }
}

# --- Cost guardrails --------------------------------------------------------

variable "retention_in_days" {
  description = "Log retention. Sentinel includes 90 days at no extra cost."
  type        = number
  default     = 90
}

variable "daily_quota_gb" {
  description = "Hard cap on ingestion per day, so a noisy source cannot run up a bill."
  type        = number
  default     = 1
}

variable "budget_amount" {
  description = "Monthly budget for the lab resource group, in the billing currency."
  type        = number
  default     = 20
}

variable "budget_contact_emails" {
  description = "Who gets budget alerts at 50, 80 and 100 percent. Leave empty to skip the budget."
  type        = list(string)
  default     = []
}

# --- Data sources -----------------------------------------------------------

variable "enable_entra_id_logs" {
  description = "Send Entra ID sign-in and audit logs to the workspace. Sign-in logs need an Entra ID P1 or P2 licence; set to false on a free tenant."
  type        = bool
  default     = true
}

# --- Detections and response -----------------------------------------------

variable "analytics_rules_enabled" {
  description = "Deploy the analytics rules enabled. Set to false to deploy them disabled for review."
  type        = bool
  default     = true
}

variable "high_value_accounts" {
  description = "Accounts for the HighValueAccounts watchlist. Role BreakGlass is used by the break-glass sign-in rule."
  type = list(object({
    upn  = string
    role = string
  }))
  default = []
}

variable "enable_identity_containment" {
  description = "Deploy the playbook that revokes a user's sessions. Needs rights to grant Microsoft Graph app roles (Privileged Role Administrator or Global Administrator)."
  type        = bool
  default     = true
}

variable "abuseipdb_api_key" {
  description = "Free AbuseIPDB API key for IP enrichment. Leave empty to skip the enrichment playbook."
  type        = string
  default     = ""
  sensitive   = true
  ephemeral   = true
}

variable "enable_ip_enrichment" {
  description = "Deploy the AbuseIPDB enrichment playbook. Set abuseipdb_api_key as well."
  type        = bool
  default     = false
}

variable "soc_webhook_url" {
  description = "Incoming webhook (Teams Workflows, Slack) for high-severity incident notifications. Leave empty to skip."
  type        = string
  default     = ""
  sensitive   = true
}
