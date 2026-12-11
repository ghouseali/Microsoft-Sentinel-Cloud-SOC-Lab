<#
.SYNOPSIS
  Safe attack simulations for the Azure Activity rules (PowerShell version of azure_activity.sh).

.DESCRIPTION
  Everything is created inside the lab resource group and deleted again. No VM, no public IP,
  nothing is exposed: the NSGs are never attached to anything. Alerts appear in Sentinel
  5-20 minutes later (Activity Log latency + rule schedule).

.EXAMPLE
  .\simulate\azure_activity.ps1 -ResourceGroup rg-soclab-sentinel -Scenario all
#>
param(
  [Parameter(Mandatory = $true)][string]$ResourceGroup,
  [ValidateSet("nsg-open", "diag-delete", "mass-delete", "all")][string]$Scenario = "all"
)
$ErrorActionPreference = "Stop"
$Tag = "sim" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

function Invoke-Az { az @args; if ($LASTEXITCODE -ne 0) { throw "az $($args -join ' ') failed" } }

function Invoke-NsgOpen {
  Write-Host "[nsg-open] creating throwaway NSG $Tag-nsg with an Allow 3389 from * rule"
  Invoke-Az network nsg create -g $ResourceGroup -n "$Tag-nsg" --tags purpose=soc-lab-simulation -o none
  Invoke-Az network nsg rule create -g $ResourceGroup --nsg-name "$Tag-nsg" -n allow-rdp-any `
    --priority 100 --direction Inbound --access Allow --protocol Tcp `
    --source-address-prefixes '*' --destination-port-ranges 3389 -o none
  Invoke-Az network nsg delete -g $ResourceGroup -n "$Tag-nsg"
  Write-Host "[nsg-open] done. Expect: 'NSG rule opens a management port to the internet'"
}

function Invoke-DiagDelete {
  $ws = az monitor log-analytics workspace list -g $ResourceGroup --query "[0].id" -o tsv
  Write-Host "[diag-delete] creating NSG + diagnostic setting, then deleting the setting"
  $nsgId = az network nsg create -g $ResourceGroup -n "$Tag-diag" --query NewNSG.id -o tsv
  # Pass the JSON through a file: quoting JSON for native commands differs between PowerShell versions.
  $logsFile = New-TemporaryFile
  '[{"category":"NetworkSecurityGroupEvent","enabled":true}]' | Set-Content -Path $logsFile -Encoding ascii
  Invoke-Az monitor diagnostic-settings create -n "$Tag-diag" --resource $nsgId --workspace $ws --logs "@$logsFile" -o none
  Remove-Item $logsFile
  Invoke-Az monitor diagnostic-settings delete -n "$Tag-diag" --resource $nsgId
  Invoke-Az network nsg delete -g $ResourceGroup -n "$Tag-diag"
  Write-Host "[diag-delete] done. Expect: 'Azure diagnostic setting deleted (logging disabled)'"
}

function Invoke-MassDelete {
  Write-Host "[mass-delete] creating and deleting 12 empty NSGs (takes a few minutes)"
  1..12 | ForEach-Object { Invoke-Az network nsg create -g $ResourceGroup -n "$Tag-bulk-$_" --tags purpose=soc-lab-simulation -o none }
  1..12 | ForEach-Object { Invoke-Az network nsg delete -g $ResourceGroup -n "$Tag-bulk-$_" }
  Write-Host "[mass-delete] done. Expect: 'Mass deletion of Azure resources by one identity'"
}

switch ($Scenario) {
  "nsg-open"    { Invoke-NsgOpen }
  "diag-delete" { Invoke-DiagDelete }
  "mass-delete" { Invoke-MassDelete }
  "all"         { Invoke-NsgOpen; Invoke-DiagDelete; Invoke-MassDelete }
}
