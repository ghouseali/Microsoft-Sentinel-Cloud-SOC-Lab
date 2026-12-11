# Deploy the lab to a free Azure account (step by step)

This guide takes you from zero to a running Microsoft Sentinel SOC with real
incidents, using a free Azure account. Plan about **1.5 hours** spread over a day:
most of it is waiting for logs to arrive. Commands are for **Windows PowerShell**;
macOS and Linux commands are the same except where noted.

## Before you start: what can cost money

| Item | Cost in this lab |
|---|---|
| Azure free account | $200 credit for 30 days. Microsoft says you are **never charged** unless you upgrade to pay-as-you-go yourself. When the credit or the 30 days run out, resources are switched off, not billed. |
| Microsoft Sentinel | Free trial: 10 GB per day for the first 31 days. This lab ingests far less than 1 GB a day. |
| Azure Activity logs | Always free in Sentinel. |
| Log Analytics | A daily cap of 1 GB is set in Terraform, so a noisy source cannot run up a bill. |
| Logic Apps, Key Vault | Fractions of a cent per run or operation. |

**Rules to stay at zero cost:**
1. Do **not** click "Upgrade to pay-as-you-go" while the lab is running.
2. Run `terraform destroy` when you are done (step 9). Set a calendar reminder for day 25.
3. Never create VMs for this lab. The simulations do not need any.

## Step 1. Create the free Azure account

1. Go to <https://azure.microsoft.com/free> and choose **Try Azure for free**.
2. Sign in with a personal Microsoft account (or create one). Use a new one just for
   the lab if you like; it keeps the lab tenant separate from anything else.
3. Verify with your phone number and a credit or debit card (not prepaid). A
   temporary verification hold of about $1 may appear and is released.
4. When the Azure portal opens, you are the **Global Administrator** of a new
   Entra ID tenant and **Owner** of the subscription. That is all the access the lab needs.

## Step 2. Install the tools

Open **PowerShell** and run:

```powershell
winget install --id Microsoft.AzureCLI -e
winget install --id Hashicorp.Terraform -e
winget install --id Git.Git -e
```

Close PowerShell, open a new window, and check:

```powershell
az version
terraform version   # must be 1.11 or newer
git --version
```

## Step 3. Get the code and sign in

```powershell
cd $HOME\Documents
git clone https://github.com/ghouseali/Microsoft-Sentinel-Cloud-SOC-Lab.git
cd Microsoft-Sentinel-Cloud-SOC-Lab

az login                       # a browser window opens; sign in with the lab account
az account show --query "{name:name, id:id}" -o table
```

Copy the **id**: that is your subscription ID.

## Step 4. Fill in the settings

```powershell
cd terraform
Copy-Item terraform.tfvars.example terraform.tfvars
notepad terraform.tfvars
```

For the first deployment, use these values (replace the ID and the email):

```hcl
subscription_id       = "<your subscription id>"
location              = "westeurope"
prefix                = "soclab"
budget_amount         = 10
budget_contact_emails = ["you@example.com"]

# A free account has no Entra ID P1/P2 licence, so start with the Azure rules.
enable_entra_id_logs        = false
enable_identity_containment = true
enable_ip_enrichment        = false
high_value_accounts         = []
```

`terraform.tfvars` is git-ignored, so your IDs and email never reach GitHub.

## Step 5. Deploy

```powershell
terraform init
terraform plan -out lab.tfplan   # read the summary: about 20 resources to add
terraform apply lab.tfplan        # takes 5 to 10 minutes
```

When it finishes, Terraform prints the outputs, including `defender_portal`.

**If `apply` fails**, the usual causes are:

| Error mentions | Fix |
|---|---|
| a resource provider is not registered | Wait 2 minutes and run `terraform apply` again. New subscriptions register providers slowly. |
| `Authorization_RequestDenied` or app role assignment | Make sure `az login` used the account that created the subscription (it is Global Administrator). |
| a table does not exist, or the rule query failed | The workspace is brand new. Wait 15 minutes and run `terraform apply` again. |
| budget start date | Remove the email from `budget_contact_emails` and apply again. The daily cap still protects you. |

Running `terraform apply` again is always safe: it only creates what is missing.

## Step 6. Open Sentinel

1. Open <https://security.microsoft.com> and sign in with the lab account.
2. If you see **Microsoft Sentinel** in the left menu, you are done. If not, go to
   **System > Settings > Microsoft Sentinel > Connect a workspace**, pick
   `log-soclab-sentinel`, make it primary and choose **Connect**.
3. Check that the analytics rules are there: **Microsoft Sentinel > Configuration > Analytics**.

Wait **20 to 30 minutes** for the first Azure Activity logs. To check, open
**Investigation & response > Hunting > Advanced hunting** and run:

```kql
AzureActivity
| where TimeGenerated > ago(1h)
| summarize count() by OperationNameValue
```

## Step 7. Run the attack simulations

From the repository folder:

```powershell
cd ..
.\simulate\azure_activity.ps1 -ResourceGroup rg-soclab-sentinel -Scenario all
```

If PowerShell refuses to run the script, run this once in the same window:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.

The script creates throwaway network security groups (free, never attached to
anything), opens RDP on one, deletes a diagnostic setting and deletes 12 NSGs.
After **15 to 30 minutes** you should see three incidents under
**Investigation & response > Incidents & alerts > Incidents**:

- NSG rule opens a management port to the internet
- Azure diagnostic setting deleted (logging disabled)
- Mass deletion of Azure resources by one identity

## Step 8. Take the screenshots

Recruiters skim, so a few clear images are worth more than many. Capture:

1. **Incident queue** showing the three incidents with their severities.
2. **One incident opened**: the entities (account, IP, Azure resource), the
   custom details, and the MITRE ATT&CK tactic.
3. **Analytics rules list** showing the deployed rules as enabled (5 Azure rules, or all 13 with Entra ID logs).
4. **Automation rules** page.
5. **Logic Apps** in the resource group (`rg-soclab-sentinel`) showing the deployed playbook.
6. **Your terminal** at the end of `terraform apply` with "Apply complete!".

Before saving, **blur or crop** your email address, tenant ID and subscription ID.
On Windows, `Win + Shift + S` takes a screenshot and the Snipping Tool can blur.
Save them as PNG files named like `01-incident-queue.png`.

## Step 9. Tear everything down

When your screenshots are saved:

```powershell
cd terraform
terraform destroy    # type "yes" when asked; takes about 5 minutes
az group list -o table   # rg-soclab-sentinel should be gone
```

This removes the workspace, Sentinel, rules, playbooks, Key Vault and the
diagnostic settings. Your free account stays, unused and unbilled.

## Optional: identity detections (Entra ID logs)

Eight of the rules read Entra ID sign-in and audit logs, which need an Entra ID P1
or P2 licence. In the Entra admin center (<https://entra.microsoft.com>) open
**Billing > Licenses > All products > Try / Buy** and look for a free
**Microsoft Entra ID P2** trial. Trials are not offered to every tenant; if you
do not see one, the Azure rules are enough for a strong portfolio.

If you get a licence:

1. Create two test users with no roles, for example `test.user1` and `breakglass.test`.
2. In `terraform.tfvars` set `enable_entra_id_logs = true` and add
   `{ upn = "breakglass.test@<your tenant>.onmicrosoft.com", role = "BreakGlass" }`
   to `high_value_accounts`, then run `terraform apply`.
3. Follow the identity table in [simulate/README.md](../simulate/README.md).

**Use only test users for these simulations.** The containment playbook revokes
the sessions of the user in the incident, so if you test with your own admin
account it will sign you out everywhere.
