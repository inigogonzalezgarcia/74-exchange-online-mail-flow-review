# Data format

Everything is read from CSV files (comma or semicolon, UTF-8 or UTF-16) in one folder. Column names are matched
case-insensitively, and the names used by Exchange Online PowerShell are accepted. Only `mailboxes.csv` is required:
each other file adds its checks. Addresses can be bare (`ana@corp.example`) or as Exchange prints them
(`smtp:ana@corp.example`, `"Ana" [SMTP:ana@corp.example]`); lists are separated by `;`. Sizes can be gigabytes
(`49.2` or `49,2`), `512 MB`, `1.5 TB` or the Exchange form `2 GB (2,147,483,648 bytes)`.

## mailboxes.csv: one row per mailbox

| Column | Also accepted | Notes |
|---|---|---|
| Mailbox | PrimarySmtpAddress, UserPrincipalName | Required |
| DisplayName | Name | |
| RecipientTypeDetails | Type | UserMailbox, SharedMailbox, RoomMailbox or EquipmentMailbox |
| Department | | |
| AccountEnabled | Enabled | `False` on a user mailbox means the person has left; on a shared mailbox, `True` means it can sign in |
| Licensed | IsLicensed | An unlicensed shared mailbox is limited to `shared_free_gb` |
| ForwardingSmtpAddress | ForwardingAddress | Forwarding set on the mailbox |
| DeliverToMailboxAndForward | KeepCopy | Whether a copy stays in the mailbox |
| SizeGB | TotalItemSizeGB | |
| QuotaGB | ProhibitSendQuota | Empty or `Unlimited`: no quota check, except unlicensed shared mailboxes |
| Owner | ManagedBy, CustomAttribute1 | The person who approves access to a shared mailbox |

## permissions.csv: one row per delegate (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Mailbox | Identity | |
| User | Trustee | Joined to mailboxes.csv to know whether the account is disabled |
| AccessRights | Right | FullAccess, SendAs or SendOnBehalf |

## inbox_rules.csv: one row per inbox rule (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Mailbox | MailboxOwnerId | |
| Name | Rule | |
| Enabled | | Disabled rules are not judged |
| ForwardTo, RedirectTo, ForwardAsAttachmentTo | | Addresses the rule sends mail to |
| DeleteMessage | | |
| MoveToFolder | | Only the folder name counts (`Inbox\RSS Feeds` is `RSS Feeds`) |
| SubjectOrBodyContainsWords | Words, SubjectContainsWords | |

## transport_rules.csv: one row per transport (mail flow) rule (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Priority | | |
| Name | | Required |
| State | | Enabled or Disabled |
| Mode | | Enforce, Audit or AuditAndNotify (test modes) |
| SetSCL | SCL | `-1` skips the spam filter |
| SenderDomainIs | SenderDomain | |
| SenderIpRanges | | |
| RedirectMessageTo, BlindCopyTo, AddToRecipients | | Addresses the rule sends mail to |
| Comments | Comment | Why the rule exists and who asked for it |
| WhenChanged | LastModified | |

## connectors.csv: one row per connector (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Name | | Required |
| Direction | | Inbound or Outbound |
| ConnectorType | Type | Partner or OnPremises |
| Enabled | | |
| SenderDomains | | Inbound: `*` or empty means any sender domain |
| SenderIPAddresses | | Inbound |
| RequireTls, RestrictDomainsToIPAddresses, RestrictDomainsToCertificate | | Inbound |
| TlsSettings | | Outbound: empty means no TLS required |
| SmartHosts, RecipientDomains | | Outbound |
| LastUsed | LastMessage | The last message through it, from a message trace or the connector report; optional |
| Comment | | |

## policies.csv: one row per outbound spam policy (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Name | Identity | |
| AutoForwardingMode | | Automatic, On or Off; only On is reported |
| AppliesTo | Recipients, Groups | Empty means the whole organisation |

## settings.json

| Setting | Default | Meaning |
|---|---|---|
| organisation | Your organisation | Title of the report |
| review | now | Date and time of the review |
| internal_domains | the mailboxes' domains | Domains that count as inside |
| allowed_forward_domains | none | Partners that mail may be forwarded to |
| free_mail | gmail.com, outlook.com, hotmail.com, yahoo.com and others | Personal mail services: forwarding to them is RED |
| hidden_folders | RSS Feeds, RSS Subscriptions, Conversation History, Archive, Deleted Items, Junk Email, Notes | Folders where a rule can hide mail |
| quota_amber_pct, quota_red_pct | 85, 95 | Share of the quota |
| shared_free_gb | 50 | Size limit of an unlicensed shared mailbox |
| stale_rule_days | 180 | Disabled or test-mode transport rules older than this |
| unused_connector_days | 90 | Connectors with no mail for longer than this |
| wide_range_bits | 24 | An on-premises inbound range wider than this prefix is too open |
| score_amber, score_red | 95, 90 | Score below which the result is AMBER or RED |
| previous_score | none | The last review's score, for the trend |
| owners | security, messaging, desk | Who gets each kind of finding |

## The rules

| Code | Finding | Severity |
|---|---|---|
| FWD-EXTERNAL | Forwarding on the mailbox to an address outside the organisation and the approved partners | RED to a personal mail service or from a disabled account, AMBER otherwise |
| AUTOFWD-ON | An outbound spam policy with AutoForwardingMode On | RED for the default policy or the whole organisation, AMBER when scoped |
| RULE-HIDE | An enabled inbox rule that deletes mail or moves it to a hidden folder, and forwards it outside or matches payment words | RED, due in one working day |
| RULE-FORWARD | An enabled inbox rule that forwards or redirects outside | RED to personal mail or from a disabled account, AMBER otherwise |
| TR-BYPASS | An enforced transport rule that sets SCL -1 | RED when it trusts a sender domain alone, AMBER when it is limited to sender IPs |
| TR-COPY | An enforced transport rule that copies or redirects mail outside | RED |
| TR-STALE | Transport rules disabled or in test mode for longer than `stale_rule_days` | AMBER |
| TR-UNDOCUMENTED | Enabled transport rules with no comment | AMBER |
| CONN-OPEN | A partner inbound connector open to any sender domain with no IP, certificate or TLS restriction; an on-premises inbound connector wider than `wide_range_bits` | RED / AMBER |
| CONN-NOTLS | Partner connectors without TLS required | AMBER |
| CONN-UNUSED | Connectors disabled or with no mail for longer than `unused_connector_days` | AMBER |
| SHARED-NO-OWNER | Shared mailboxes with no owner, or owned by a disabled account | AMBER |
| SHARED-SIGNIN | Shared, room or equipment mailboxes whose account can sign in | AMBER |
| ACCESS-LEAVER | Full Access, Send As or Send on Behalf held by disabled accounts | RED when there is Send As, AMBER otherwise |
| QUOTA-FULL, QUOTA-NEAR | Mailboxes at `quota_red_pct` or `quota_amber_pct` of their quota | RED / AMBER |

The limits are this tool's example of an organisation's own, not a standard.

## The score

The share of mailboxes with no finding of their own (forwarding, inbox rules, ownership, sign-in, delegated access
or quota). Transport rules, connectors and policies do not count in the score, but any red finding makes the result
RED; otherwise any amber finding makes it AMBER, and so does a score below `score_amber`.
