#!/usr/bin/env bash
# Safe attack simulations for the Azure Activity rules.
#
# Everything is created inside the lab resource group and deleted again. No VM,
# no public IP, nothing is exposed: the NSG is never attached to anything.
# Alerts show up in Sentinel 5-20 minutes later (Activity Log latency + rule schedule).
#
#   ./simulate/azure_activity.sh <resource-group> nsg-open    # NSG rule opens RDP to the internet
#   ./simulate/azure_activity.sh <resource-group> diag-delete # diagnostic setting deleted
#   ./simulate/azure_activity.sh <resource-group> mass-delete # 12 resources deleted in a row
#   ./simulate/azure_activity.sh <resource-group> all
set -euo pipefail

RG="${1:?resource group, e.g. rg-soclab-sentinel}"
SCENARIO="${2:-all}"
TAG="sim$(date +%s)"

nsg_open() {
  echo "[nsg-open] creating throwaway NSG ${TAG}-nsg with an Allow 3389 from * rule"
  az network nsg create -g "$RG" -n "${TAG}-nsg" --tags purpose=soc-lab-simulation -o none
  az network nsg rule create -g "$RG" --nsg-name "${TAG}-nsg" -n allow-rdp-any \
    --priority 100 --direction Inbound --access Allow --protocol Tcp \
    --source-address-prefixes '*' --destination-port-ranges 3389 -o none
  az network nsg delete -g "$RG" -n "${TAG}-nsg"
  echo "[nsg-open] done. Expect: 'NSG rule opens a management port to the internet'"
}

diag_delete() {
  local ws nsg_id
  ws=$(az monitor log-analytics workspace list -g "$RG" --query "[0].id" -o tsv)
  echo "[diag-delete] creating NSG + diagnostic setting, then deleting the setting"
  nsg_id=$(az network nsg create -g "$RG" -n "${TAG}-diag" --query NewNSG.id -o tsv)
  az monitor diagnostic-settings create -n "${TAG}-diag" --resource "$nsg_id" --workspace "$ws" \
    --logs '[{"category":"NetworkSecurityGroupEvent","enabled":true}]' -o none
  az monitor diagnostic-settings delete -n "${TAG}-diag" --resource "$nsg_id"
  az network nsg delete -g "$RG" -n "${TAG}-diag"
  echo "[diag-delete] done. Expect: 'Azure diagnostic setting deleted (logging disabled)'"
}

mass_delete() {
  echo "[mass-delete] creating and deleting 12 empty NSGs"
  for i in $(seq 1 12); do
    az network nsg create -g "$RG" -n "${TAG}-bulk-$i" --tags purpose=soc-lab-simulation -o none &
  done
  wait
  for i in $(seq 1 12); do
    az network nsg delete -g "$RG" -n "${TAG}-bulk-$i" &
  done
  wait
  echo "[mass-delete] done. Expect: 'Mass deletion of Azure resources by one identity'"
}

case "$SCENARIO" in
  nsg-open) nsg_open ;;
  diag-delete) diag_delete ;;
  mass-delete) mass_delete ;;
  all) nsg_open; diag_delete; mass_delete ;;
  *) echo "unknown scenario $SCENARIO"; exit 2 ;;
esac
