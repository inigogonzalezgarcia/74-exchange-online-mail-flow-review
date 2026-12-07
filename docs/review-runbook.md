# Running the mail flow review

## Every month (45 minutes, with security, the messaging team and the service desk lead)

1. Export with `scripts/export_exchange.ps1` (read-only) and run `python -m mailflow review data/`.
2. Open `mail-pack.md`: the result, the decisions and the red findings first.
3. Inbox rules that hide mail first: they are the usual sign of a compromised mailbox, and they cannot wait for the meeting.
4. Then external forwarding, then the transport rules and connectors that let mail skip the checks.
5. Send each owner their part of `actions.csv` and keep `previous_score` in `settings.json` for the next review.

## An inbox rule that hides mail

- Disable the rule first, then reset the password and revoke the sessions (Revoke-MgUserSignInSession).
- Read the sign-in log for that account and the unified audit log (New-InboxRule, Set-InboxRule, mail sent) for the last 30 days.
- Run a message trace for what the rule forwarded, and warn the suppliers or customers who may have received a fake payment change.
- Check whether the attacker also added a forwarding address, a delegate or an app consent.

## External forwarding

- Ask the person and their manager whether it was approved, and remove it if it was not.
- Forwarding from someone who has left goes the same day: the mailbox is still receiving customer mail.
- Keep the policy's automatic forwarding Off, and allow named partner domains through remote domains or a scoped policy.

## Transport rules

- A rule that skips the spam filter by sender domain alone lets anyone forge that domain: use the Tenant Allow/Block List or advanced delivery instead.
- A rule that copies mail to an outside address needs an owner and a reason, or it goes.
- Write in each rule's comments why it exists, who asked for it and the ticket; remove disabled and test rules nobody claims.

## Connectors

- A partner connector open to any domain, without IP or certificate restriction, trusts mail that only claims to come from the partner.
- Require TLS with each partner once they confirm they support it.
- Remove connectors that carry no mail, after checking with their owner.

## Shared mailboxes

- Each one has an owner who approves access.
- Block sign-in on every shared, room and equipment mailbox: people open them with their own accounts.
- Removing a leaver's Full Access and Send As belongs on the leaver checklist, not in this review.

## Quotas

- Mailboxes that stop sending are a ticket on Monday morning: turn on the archive with a retention policy before they do.
- An unlicensed shared mailbox cannot grow past 50 GB: license it (an archive on a shared mailbox needs a licence too) or clean it up with its owner.

## What to keep as evidence

The pack, `findings.csv` and `actions.csv` of each review, with the decisions taken and their owners.
