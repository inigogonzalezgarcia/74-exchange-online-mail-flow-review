# Exchange Online Mail Flow Review

The question for the monthly review of Exchange Online: where does mail leave the organisation without anyone having
decided it, and what lets mail in without the usual checks? It reads the mailboxes, their delegates and inbox rules,
the transport rules, the connectors and the outbound spam policies, and puts together:

- **External forwarding:** mailboxes forwarding to outside addresses, especially personal mail and people who have left, and policies that allow automatic forwarding.
- **Inbox rules:** rules that forward or redirect outside, and rules that hide mail (delete it or move it to RSS Feeds or Archive), the usual sign of a compromised mailbox.
- **Transport rules:** rules that skip the spam filter, rules that copy mail to an outside address, rules left disabled or in test mode, and rules nobody documented.
- **Connectors:** inbound connectors that accept mail from anyone, connectors without TLS, and connectors nobody uses.
- **Shared mailboxes and access:** shared mailboxes with no owner, accounts that can sign in, and Full Access or Send As still held by people who left.
- **Quotas:** mailboxes about to stop sending, and unlicensed shared mailboxes near 50 GB.

Every finding has an owner and a due date, the share of mailboxes with nothing to fix is the **score**, the choices
(investigate the mailboxes whose rules hide mail, stop the external forwarding nobody approved, close the open
connectors, fix the transport rules, give every shared mailbox an owner and remove leavers' access, deal with the
quotas) become **decisions**, and `mail-pack.md` is the page for the review.

Python 3.10+, standard library only. It runs with fictional demo data out of the box. A read-only PowerShell exporter
reads Exchange Online PowerShell and Microsoft Graph.

It sits next to [27-m365-tenant-governance-review](https://github.com/inigogonzalezgarcia/27-m365-tenant-governance-review),
for the tenant as a whole, and [37-iam-access-review](https://github.com/inigogonzalezgarcia/37-iam-access-review),
for joiners, movers and leavers.

![Report generated from the demo data](docs/report.webp)

## Why

Mail flow rarely breaks loudly. It drifts:

- someone in Sales sets a forward to their personal Gmail "to answer from the phone", and leaves the company with it still on;
- a compromised mailbox gets an inbox rule that sends every message about an invoice to an outside address and hides it in RSS Feeds;
- a transport rule written years ago lets anything that claims to come from the bank skip the spam filter;
- a connector set up for a partner pilot still accepts mail from any domain;
- the shared mailboxes keep Send As for people who left months ago.

The review reads all of it together, and turns it into a short list of decisions. The targets and limits are in
`settings.json`; the rules are in `mailflow/checks.py`.

## What it checks

| Area | Code | Finding | Severity |
|---|---|---|---|
| External forwarding | FWD-EXTERNAL | Forwarding on the mailbox to an address outside the organisation and the approved partners | RED to personal mail or from a disabled account |
| External forwarding | AUTOFWD-ON | An outbound spam policy with automatic forwarding On | RED for the whole organisation / AMBER when scoped |
| Inbox rules | RULE-HIDE | A rule that deletes mail or moves it to a hidden folder, and forwards it outside or matches payment words | RED, due in one working day |
| Inbox rules | RULE-FORWARD | A rule that forwards or redirects outside | RED to personal mail or from a disabled account |
| Transport rules | TR-BYPASS, TR-COPY | SCL -1 (skips the spam filter); a copy or redirect to an outside address | RED by sender domain alone / RED |
| Transport rules | TR-STALE, TR-UNDOCUMENTED | Disabled or in test mode for 180 days; enabled with no comment | AMBER |
| Connectors | CONN-OPEN | A partner inbound connector open to any domain with no IP, certificate or TLS restriction; an on-premises range wider than /24 | RED / AMBER |
| Connectors | CONN-NOTLS, CONN-UNUSED | Partner connectors without TLS; connectors disabled or with no mail for 90 days | AMBER |
| Shared mailboxes and access | SHARED-NO-OWNER, SHARED-SIGNIN | No owner, or owned by someone who left; sign-in allowed | AMBER |
| Shared mailboxes and access | ACCESS-LEAVER | Full Access, Send As or Send on Behalf held by disabled accounts | RED with Send As |
| Quotas | QUOTA-FULL, QUOTA-NEAR | At 95 % or 85 % of the quota, or of 50 GB for an unlicensed shared mailbox | RED / AMBER |

The limits are this tool's example of an organisation's own, not a standard. [docs/data-format.md](docs/data-format.md) has every rule, column, setting and how the score is calculated.

## Outputs

| File | What |
|---|---|
| `report.html` | Score with its trend, tiles, decisions, every finding by area, the transport rules, the connectors and the mailboxes with a finding |
| `mail-pack.md` | One page for the review: result, decisions, red and amber findings, transport rules, connectors, headlines |
| `mailboxes.csv` | Each mailbox with its type, sign-in, licence, owner, forwarding, inbox rules, delegates, size, quota and findings |
| `transport-rules.csv`, `connectors.csv` | Each transport rule and connector with its settings and findings |
| `findings.csv`, `actions.csv` | Every finding with severity, owner and due date; the same as actions with a reference and a done column |

## Try it

```bash
git clone https://github.com/inigogonzalezgarcia/74-exchange-online-mail-flow-review.git
cd 74-exchange-online-mail-flow-review
python -m mailflow demo
```

Open `output/report.html` and `output/mail-pack.md`.

### The demo data

The demo is a made-up food distributor, Northwind Traders, with its head office in Madrid and warehouses in Valencia
and Zaragoza, reviewing its Exchange Online mail flow on Monday 7 December 2026: 382 mailboxes (340 people, 12 of
whom have left, 32 shared mailboxes and 10 rooms and equipment), 138 delegated permissions, 82 inbox rules, 11
transport rules, 7 connectors and 2 outbound spam policies.

Everything is fictional: the company, the people, the addresses and the figures (the domains end in `.example`). The
problems are placed on purpose:

- **External forwarding:** a salesperson who has left still forwards everything to a Gmail address, another forwards to Hotmail, and a warehouse manager forwards to an outside consultant; a policy allows automatic forwarding for the Sales team.
- **Inbox rules:** an accounts payable clerk has a rule named "." that sends mail about invoices, payments and IBANs to an Outlook.com address and moves it to RSS Feeds; another Finance mailbox deletes mail about transfers and bank details; two salespeople forward to Gmail.
- **Transport rules:** any message from the bank's domain skips the spam filter; a rule from 2020 still copies mail to an archive vendor whose contract ended; three rules disabled or in test mode; three with no comment.
- **Connectors:** a partner connector for an EDI pilot accepts mail from any domain with no restriction; the scanners' relay accepts a whole /16; an outbound partner connector without TLS; two connectors unused.
- **Shared mailboxes and access:** 10 shared mailboxes with no owner, 7 shared and room mailboxes that can sign in, and 16 permissions on 13 mailboxes still held by 7 people who have left, 3 of them Send As (one on the treasury mailbox).
- **Quotas:** the invoices shared mailbox, unlicensed, at 48.9 of 50 GB; three warehouse mailboxes at 1.9 GB or more of 2 GB.

The result: **RED**; 337 of 382 mailboxes (88.2 %) with nothing to fix, 3.1 points down on the last review; 11 red and
12 amber findings and 6 decisions.

## Use it with your own data

1. Export (read-only), with a Global Reader account or View-Only Organization Management:
   ```powershell
   Connect-ExchangeOnline
   Connect-MgGraph -Scopes User.Read.All
   .\scripts\export_exchange.ps1 -Out data
   ```
   Or export the same columns from the admin centre or your own scripts: the usual Exchange names are recognised.
2. Write `data/settings.json` (your internal domains and the partner domains that mail may be forwarded to; owners of shared mailboxes go in CustomAttribute1 or the Owner column), then build the outputs:
   ```bash
   python -m mailflow review data/
   ```

The exporter only reads, through documented Get-* cmdlets of Exchange Online PowerShell and Microsoft Graph, but it
has not been run against every tenant (property names and formats change between module versions, and inbox rules
are read mailbox by mailbox, which is slow in a large tenant): compare a few rows with the admin centre before relying
on it. [docs/review-runbook.md](docs/review-runbook.md) has the monthly cycle and what to do with a rule that hides
mail, external forwarding, transport rules, connectors, shared mailboxes and quotas.

The exports contain addresses, names, inbox rules and permissions. Keep them inside your organisation:

- real files at the top level (`mailboxes*.csv`, `permissions*.csv`, `inbox_rules*.csv`, `transport_rules*.csv`, `connectors*.csv`, `policies*.csv`, `settings.json`, `data/`) and the `output/` folder are excluded from Git by `.gitignore`;
- only the fictional files in `sample_data/` are committed;
- the exporter uses the session of the person who connected and writes no credentials to disk.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

GitHub Actions runs them on Python 3.10 and 3.12 on every push, checks that the committed sample data is what the simulator writes, and keeps the demo report and a screenshot as build artifacts.

12 tests: sizes, addresses and IP ranges; a clean tenant with no findings; forwarding on the mailbox, with approved partners and internal addresses left alone; automatic forwarding policies; inbox rules that hide mail or forward it; transport rules that bypass the spam filter, copy mail out, are stale or undocumented; open, unencrypted and unused connectors; shared mailboxes, sign-in and leavers' access; quotas, including unlicensed shared mailboxes; the score, the status and other column names; the demo end to end; and a deterministic demo.

## Next steps

- Run it every month, and keep the score as `previous_score`.
- Send each owner their part of `actions.csv`.
- Add the message trace of the last days, to count how much mail each forward and connector actually carried.
- Read SPF, DKIM and DMARC for the accepted domains next to the connectors.

## Background

Built from my work with Microsoft 365 mail:

- managing Exchange Online as part of the Microsoft 365 tenant, as Global Admin, with Conditional Access and PIM;
- Microsoft Graph for reporting and automation;
- the joiners, movers and leavers side of mailboxes and shared mailboxes.

Written from scratch with fictional data; no employer data, systems or exports are used.

## Customisation and contact

Want this adapted to your environment? For example:

- your own partner domains, limits and owners;
- the message trace and DMARC reports as extra sources;
- a pack for each department from the actions;
- the pack in your team's wiki or ticketing tool.

Get in touch:

- Website (contact form): [inigogonzalezgarcia.github.io](https://inigogonzalezgarcia.github.io/about.html#contacto)
- LinkedIn: [linkedin.com/in/igonzalez93](https://www.linkedin.com/in/igonzalez93)

## License

MIT
