<#
.SYNOPSIS
  Read-only export for mailflow: mailboxes.csv (type, account state, forwarding, size and quota), permissions.csv
  (Full Access and Send As), inbox_rules.csv, transport_rules.csv, connectors.csv and policies.csv (outbound spam
  policies), from Exchange Online PowerShell and Microsoft Graph.

.DESCRIPTION
  Only Get-* cmdlets: nothing is changed in the tenant. Connect first, with a read-only role (Global Reader, or
  View-Only Organization Management in Exchange and User.Read.All in Graph):

    Connect-ExchangeOnline
    Connect-MgGraph -Scopes User.Read.All

  The account state (AccountEnabled) and the licence come from Graph. The owner of a shared mailbox is not an
  Exchange property: this script reads it from CustomAttribute1, so write the owner's address there (or fill the
  Owner column by hand). Inbox rules are read mailbox by mailbox, which takes a while in a large tenant: use
  -SkipInboxRules for a first run. LastUsed of the connectors is left empty: fill it from a message trace or the
  connector report if you want the CONN-UNUSED check. Check a few rows against the admin centre before relying on it.

.EXAMPLE
  .\scripts\export_exchange.ps1 -Out data
#>
param(
    [string] $Out = "data",
    [switch] $SkipInboxRules
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
function Join([object] $x) { if ($null -eq $x) { "" } else { (@($x) | ForEach-Object { "$_" }) -join ";" } }

# --- mailboxes
$types = "UserMailbox", "SharedMailbox", "RoomMailbox", "EquipmentMailbox"
$boxes = Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails $types `
    -Properties DisplayName, RecipientTypeDetails, ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward, ProhibitSendQuota, CustomAttribute1, ExternalDirectoryObjectId
$rows = foreach ($m in $boxes) {
    $u = Get-MgUser -UserId $m.ExternalDirectoryObjectId -Property AccountEnabled, Department, AssignedLicenses -ErrorAction SilentlyContinue
    $st = Get-EXOMailboxStatistics -Identity $m.ExternalDirectoryObjectId -ErrorAction SilentlyContinue
    $fwd = "$($m.ForwardingSmtpAddress)"
    if (-not $fwd -and $m.ForwardingAddress) { $fwd = (Get-EXORecipient -Identity $m.ForwardingAddress -ErrorAction SilentlyContinue).PrimarySmtpAddress }
    [pscustomobject]@{
        Mailbox                    = $m.PrimarySmtpAddress
        DisplayName                = $m.DisplayName
        RecipientTypeDetails       = $m.RecipientTypeDetails
        Department                 = $u.Department
        AccountEnabled             = $u.AccountEnabled
        Licensed                   = [bool]($u.AssignedLicenses.Count)
        ForwardingSmtpAddress      = $fwd
        DeliverToMailboxAndForward = $m.DeliverToMailboxAndForward
        SizeGB                     = "$($st.TotalItemSize)"
        QuotaGB                    = "$($m.ProhibitSendQuota)"
        Owner                      = $m.CustomAttribute1
    }
}
$rows | Export-Csv (Join-Path $Out "mailboxes.csv") -NoTypeInformation -Encoding UTF8

# --- Full Access and Send As on shared, room and equipment mailboxes
$shared = $boxes | Where-Object { $_.RecipientTypeDetails -ne "UserMailbox" }
$perm = foreach ($m in $shared) {
    Get-EXOMailboxPermission -Identity $m.PrimarySmtpAddress | Where-Object { $_.User -like "*@*" -and -not $_.IsInherited -and $_.AccessRights -contains "FullAccess" } |
        ForEach-Object { [pscustomobject]@{ Mailbox = $m.PrimarySmtpAddress; User = $_.User; AccessRights = "FullAccess" } }
    Get-EXORecipientPermission -Identity $m.PrimarySmtpAddress | Where-Object { $_.Trustee -like "*@*" -and $_.AccessRights -contains "SendAs" } |
        ForEach-Object { [pscustomobject]@{ Mailbox = $m.PrimarySmtpAddress; User = $_.Trustee; AccessRights = "SendAs" } }
}
$perm | Export-Csv (Join-Path $Out "permissions.csv") -NoTypeInformation -Encoding UTF8

# --- inbox rules
if (-not $SkipInboxRules) {
    $rules = foreach ($m in $boxes | Where-Object { $_.RecipientTypeDetails -in "UserMailbox", "SharedMailbox" }) {
        Get-InboxRule -Mailbox $m.PrimarySmtpAddress -ErrorAction SilentlyContinue | ForEach-Object {
            [pscustomobject]@{
                Mailbox                    = $m.PrimarySmtpAddress
                Name                       = $_.Name
                Enabled                    = $_.Enabled
                ForwardTo                  = Join $_.ForwardTo
                RedirectTo                 = Join $_.RedirectTo
                ForwardAsAttachmentTo      = Join $_.ForwardAsAttachmentTo
                DeleteMessage              = $_.DeleteMessage
                MoveToFolder               = "$($_.MoveToFolder)"
                SubjectOrBodyContainsWords = Join ($_.SubjectOrBodyContainsWords + $_.SubjectContainsWords)
            }
        }
    }
    $rules | Export-Csv (Join-Path $Out "inbox_rules.csv") -NoTypeInformation -Encoding UTF8
}

# --- transport rules
Get-TransportRule -ResultSize Unlimited | ForEach-Object {
    [pscustomobject]@{
        Priority          = $_.Priority
        Name              = $_.Name
        State             = $_.State
        Mode              = $_.Mode
        SetSCL            = $_.SetSCL
        SenderDomainIs    = Join $_.SenderDomainIs
        SenderIpRanges    = Join $_.SenderIpRanges
        RedirectMessageTo = Join $_.RedirectMessageTo
        BlindCopyTo       = Join $_.BlindCopyTo
        AddToRecipients   = Join $_.AddToRecipients
        Comments          = $_.Comments
        WhenChanged       = $_.WhenChanged.ToString("yyyy-MM-dd HH:mm:ss")
    }
} | Export-Csv (Join-Path $Out "transport_rules.csv") -NoTypeInformation -Encoding UTF8

# --- connectors
$conn = @()
$conn += Get-InboundConnector | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; Direction = "Inbound"; ConnectorType = $_.ConnectorType; Enabled = $_.Enabled; SenderDomains = Join $_.SenderDomains
        SenderIPAddresses = Join $_.SenderIPAddresses; RequireTls = $_.RequireTls; RestrictDomainsToIPAddresses = $_.RestrictDomainsToIPAddresses
        RestrictDomainsToCertificate = $_.RestrictDomainsToCertificate; TlsSettings = ""; SmartHosts = ""; RecipientDomains = ""; LastUsed = ""; Comment = $_.Comment }
}
$conn += Get-OutboundConnector | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; Direction = "Outbound"; ConnectorType = $_.ConnectorType; Enabled = $_.Enabled; SenderDomains = ""
        SenderIPAddresses = ""; RequireTls = ""; RestrictDomainsToIPAddresses = ""; RestrictDomainsToCertificate = ""; TlsSettings = "$($_.TlsSettings)"
        SmartHosts = Join $_.SmartHosts; RecipientDomains = Join $_.RecipientDomains; LastUsed = ""; Comment = $_.Comment }
}
$conn | Export-Csv (Join-Path $Out "connectors.csv") -NoTypeInformation -Encoding UTF8

# --- outbound spam policies (automatic forwarding)
$scope = @{}
Get-HostedOutboundSpamFilterRule -ErrorAction SilentlyContinue | ForEach-Object {
    $scope[$_.HostedOutboundSpamFilterPolicy] = Join (@($_.From) + @($_.FromMemberOf) + @($_.SenderDomainIs))
}
Get-HostedOutboundSpamFilterPolicy | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; AutoForwardingMode = $_.AutoForwardingMode; AppliesTo = $scope[$_.Name] }
} | Export-Csv (Join-Path $Out "policies.csv") -NoTypeInformation -Encoding UTF8

Write-Host "Exported to $Out. Add settings.json (internal_domains, allowed_forward_domains) and run: python -m mailflow review $Out"
