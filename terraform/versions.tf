terraform {
  required_version = ">= 1.11" # write-only attributes keep secrets out of state

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy = true
    }
    resource_group {
      # Lets `terraform destroy` remove the lab even if Sentinel added resources.
      prevent_deletion_if_contains_resources = false
    }
  }
  subscription_id = var.subscription_id

  # A new subscription has most resource providers unregistered.
  resource_providers_to_register = [
    "Microsoft.Consumption",
    "Microsoft.Insights",
    "Microsoft.KeyVault",
    "Microsoft.Logic",
    "Microsoft.OperationalInsights",
    "Microsoft.OperationsManagement",
    "Microsoft.SecurityInsights",
    "Microsoft.Web",
  ]
}

provider "azuread" {}
