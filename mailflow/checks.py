"""The review. First where mail leaves the organisation without anyone deciding it: forwarding set on mailboxes, inbox
rules that forward or redirect outside, and outbound spam policies that allow automatic forwarding. Then inbox rules
that hide mail, the usual sign of a compromised mailbox. Then the transport rules: rules that skip the spam filter,
rules that copy mail to an outside address, rules left disabled or in test mode, and rules nobody documented. Then the
connectors: inbound connectors that accept mail from anyone, connectors without TLS and connectors nobody uses. Then the
shared mailboxes: no owner, sign-in allowed, and access still held by people who left. Then the quotas. Each finding
has a severity, an owner and a due date; a score; decisions."""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta

from .model import Data, _norm, domain

AREAS = {"forwarding": "External forwarding", "inbox": "Inbox rules", "transport": "Transport rules", "connectors": "Connectors",
         "shared": "Shared mailboxes and access", "quotas": "Quotas"}
SEV = {"RED": 0, "AMBER": 1}
FINANCE = ("invoice", "factura", "payment", "pago", "iban", "transfer", "transferencia", "remittance", "bank", "banco", "wire", "swift", "urgent", "urgente")


@dataclass
class Finding:
    code: str
    severity: str
    area: str
    subject: str
    text: str
    owner: str = ""
    due: datetime | None = None
    action: str = ""


@dataclass
class Review:
    findings: list[Finding] = field(default_factory=list)
    mailboxes: list[dict] = field(default_factory=list)
    rules: list[dict] = field(default_factory=list)
    connectors: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    score: float = 0.0
    status: str = "GREEN"
    clean: int = 0
    total: int = 0


def pl(n: float, word: str, plural: str | None = None) -> str:
    return f"{n:g} {word if n == 1 else plural or word + 's'}"


def _list(xs, n: int = 6) -> str:
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def pct(a: float, b: float) -> float:
    return round(100 * a / b, 1) if b else 0.0


def workday(x: datetime) -> datetime:
    while x.weekday() >= 5:
        x += timedelta(days=1)
    return x


def wide(ranges: list[str], bits: int) -> list[str]:
    """IP ranges wider than /bits (or a bare '*')."""
    out = []
    for r in ranges:
        if r.strip() in ("*", "0.0.0.0/0"):
            out.append(r)
            continue
        try:
            net = ipaddress.ip_network(r.strip(), strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen < bits:
            out.append(r)
    return out


def review(d: Data) -> Review:
    s, own = d.settings, d.settings.owners
    rv = Review()
    now = s.review
    today = now.date()
    inside = d.internal()
    allowed = {x.lower() for x in s.allowed_forward_domains}
    free = {x.lower() for x in s.free_mail}
    hidden = {_norm(x) for x in s.hidden_folders}
    box = {m.address: m for m in d.mailboxes}
    bad = defaultdict(set)

    def add(f: Finding, mailboxes=(), days: int | None = None):
        f.due = workday(datetime.combine(today + timedelta(days=days if days is not None else 3 if f.severity == "RED" else 14), time(17, 0)))
        rv.findings.append(f)
        for a in mailboxes:
            bad[a].add(f.code)

    def outside(a: str) -> bool:
        return bool(domain(a)) and domain(a) not in inside and domain(a) not in allowed

    def who(a: str) -> str:
        m = box.get(a)
        return f"{m.name or a}" if m else a

    # --- forwarding on the mailbox
    for m in sorted(d.mailboxes, key=lambda m: m.address):
        if m.forward and outside(m.forward):
            fm, gone = domain(m.forward) in free, not m.enabled and m.kind == "User"
            add(Finding("FWD-EXTERNAL", "RED" if fm or gone else "AMBER", "forwarding", m.address,
                        f"Every message to {m.name or m.address}{' (' + m.department + ')' if m.department else ''} is forwarded to {m.forward}"
                        + (", a personal mail service" if fm else ", outside the organisation and the approved partners")
                        + ("; the account is disabled: the person has left" if gone else "")
                        + ("; a copy stays in the mailbox" if m.keep else "; no copy stays in the mailbox"),
                        own["security"], None, "Remove the forwarding (Set-Mailbox -ForwardingSmtpAddress $null), ask the manager whether it was approved, "
                        "and check what was forwarded in a message trace"), [m.address])
    for p in d.policies:
        if _norm(p.mode) == "on":
            scope = p.applies or "every mailbox"
            add(Finding("AUTOFWD-ON", "RED" if not p.applies or _norm(p.name).startswith("default") else "AMBER", "forwarding", p.name,
                        f"The outbound spam policy allows automatic forwarding to any outside address (AutoForwardingMode On) for {scope}",
                        own["security"], None, "Set AutoForwardingMode to Off, and allow forwarding only to named domains through remote domains or a "
                        "policy scoped to the few mailboxes that need it"))

    # --- inbox rules
    for r in sorted((r for r in d.inbox_rules if r.enabled), key=lambda r: (r.mailbox, r.name)):
        m = box.get(r.mailbox)
        out = [a for a in r.to if outside(a)]
        hides = r.delete or _norm(r.move) in hidden
        money = [w for w in r.words if any(k in _norm(w) for k in FINANCE)]
        name = who(r.mailbox)
        if hides and (out or money):
            add(Finding("RULE-HIDE", "RED", "inbox", r.mailbox, f"The inbox rule '{r.name or '(no name)'}' of {name} "
                        + (f"sends mail{' containing ' + _list(repr(w) for w in r.words) if r.words else ''} to {_list(out)} and " if out else
                           f"takes mail containing {_list(repr(w) for w in money)} and ")
                        + ("deletes it" if r.delete else f"moves it to {r.move}") + ", so the person never sees it",
                        own["security"], None, "Treat the mailbox as compromised: disable the rule, reset the password, revoke the sessions, read the "
                        "sign-in log and the audit log for the last 30 days, and check what was sent and to whom"), [r.mailbox], 1)
        elif out:
            fm = [a for a in out if domain(a) in free]
            gone = m is not None and not m.enabled and m.kind == "User"
            add(Finding("RULE-FORWARD", "RED" if fm or gone else "AMBER", "inbox", r.mailbox, f"The inbox rule '{r.name or '(no name)'}' of {name} forwards "
                        + (f"mail containing {_list(repr(w) for w in r.words)}" if r.words else "every message") + f" to {_list(out)}"
                        + (", a personal mail service" if fm else "") + ("; the account is disabled" if gone else ""),
                        own["security"], None, "Disable the rule and ask the person and their manager why it exists; with no business reason, remove it"), [r.mailbox])

    # --- transport rules
    for t in sorted(d.transport_rules, key=lambda t: t.priority):
        on = t.enabled and _norm(t.mode) == "enforce"
        if on and t.scl.strip() == "-1":
            by_domain = t.sender_domains and not t.sender_ips
            cond = (f"any message whose sender domain is {_list(t.sender_domains)}" if by_domain else
                    f"messages from {_list(t.sender_ips)}" if t.sender_ips else "the messages it matches")
            add(Finding("TR-BYPASS", "RED" if by_domain or not t.sender_ips else "AMBER", "transport", t.name,
                        f"Priority {t.priority}: sets the spam confidence level to -1 for {cond}, so they skip the spam filter"
                        + ("; a sender domain is easy to forge, so anyone can use it to deliver phishing" if by_domain else ""),
                        own["messaging"], None, "Remove the bypass; if a sender is being blocked, add it to the Tenant Allow/Block List or an "
                        "advanced delivery policy, and never skip the filter by sender domain alone"))
        if on and [a for a in t.copies if domain(a) not in inside]:
            ext = [a for a in t.copies if domain(a) not in inside]
            add(Finding("TR-COPY", "RED", "transport", t.name, f"Priority {t.priority}: copies or redirects the mail it matches to {_list(ext)}, outside the organisation"
                        + (f"; last changed {t.changed:%d %b %Y}" if t.changed else ""),
                        own["messaging"], None, "Find out who needs the copy; if nobody does, disable the rule and remove it after a week"))
    stale = [t for t in d.transport_rules if (not t.enabled or _norm(t.mode) != "enforce") and (t.changed is None or (now - t.changed).days > s.stale_rule_days)]
    if stale:
        add(Finding("TR-STALE", "AMBER", "transport", "Transport rules", f"{pl(len(stale), 'rule')} disabled or in test mode for more than {s.stale_rule_days} days: "
                    + _list(f"{t.name} ({'disabled' if not t.enabled else t.mode.lower()}" + (f", since {t.changed:%b %Y})" if t.changed else ")") for t in stale),
                    own["messaging"], None, "Enforce the ones still wanted and remove the rest: a forgotten rule can be enabled by mistake"))
    undoc = [t for t in d.transport_rules if t.enabled and not t.comments.strip()]
    if undoc:
        add(Finding("TR-UNDOCUMENTED", "AMBER", "transport", "Transport rules", f"{pl(len(undoc), 'enabled rule')} with no comment saying why {'it exists' if len(undoc) == 1 else 'they exist'} or who asked for {'it' if len(undoc) == 1 else 'them'}: "
                    + _list(t.name for t in sorted(undoc, key=lambda t: t.priority)), own["messaging"], None,
                    "Write the reason, the requester and the ticket in each rule's comments"))

    # --- connectors
    for c in d.connectors:
        if not c.enabled or c.direction != "Inbound":
            continue
        anyone = not c.sender_domains or "*" in c.sender_domains
        if c.kind == "Partner" and anyone and not (c.restrict_ips or c.restrict_cert or c.require_tls):
            add(Finding("CONN-OPEN", "RED", "connectors", c.name, "Partner inbound connector that accepts mail from any sender domain, with no IP or "
                        "certificate restriction and no TLS required: mail that claims to come through it is trusted",
                        own["messaging"], None, "Limit it to the partner's domains and IP addresses or certificate and require TLS, or remove it if the partner no longer sends"))
        elif c.kind == "OnPremises" and wide(c.sender_ips, s.wide_range_bits):
            add(Finding("CONN-OPEN", "AMBER", "connectors", c.name, f"On-premises inbound connector that accepts mail from {_list(wide(c.sender_ips, s.wide_range_bits))}, "
                        f"wider than a /{s.wide_range_bits}: any machine in that range can send as the organisation",
                        own["messaging"], None, "Narrow it to the addresses of the servers and devices that relay mail"))
    notls = [c for c in d.connectors if c.enabled and c.kind == "Partner" and
             ((c.direction == "Outbound" and _norm(c.tls) in ("", "none", "null")) or (c.direction == "Inbound" and not c.require_tls and c.sender_domains and "*" not in c.sender_domains))]
    if notls:
        add(Finding("CONN-NOTLS", "AMBER", "connectors", "Partner connectors", f"{pl(len(notls), 'partner connector')} without TLS required: "
                    + _list(f"{c.name} ({c.direction.lower()})" for c in notls), own["messaging"], None,
                    "Require TLS (inbound RequireTls, outbound TlsSettings DomainValidation or CertificateValidation) once the partner confirms they support it"))
    idle = [c for c in d.connectors if not c.enabled or (c.last_used and (now - c.last_used).days > s.unused_connector_days)]
    if idle:
        add(Finding("CONN-UNUSED", "AMBER", "connectors", "Connectors", f"{pl(len(idle), 'connector')} disabled or with no mail for more than {s.unused_connector_days} days: "
                    + _list(f"{c.name} ({'disabled' if not c.enabled else 'last mail ' + format(c.last_used, '%d %b %Y')})" for c in idle),
                    own["messaging"], None, "Confirm with the owner that nothing sends through them, and remove them"))

    # --- shared mailboxes and access
    shared = [m for m in d.mailboxes if m.kind in ("Shared", "Room", "Equipment")]
    noown = [m for m in shared if m.kind == "Shared" and (not m.owner or (m.owner in box and not box[m.owner].enabled))]
    if noown:
        left = [m for m in noown if m.owner]
        add(Finding("SHARED-NO-OWNER", "AMBER", "shared", "Shared mailboxes", f"{pl(len(noown), 'shared mailbox', 'shared mailboxes')} with no owner"
                    + (f" ({len(left)} owned by someone who has left)" if left else "") + ": " + _list(m.address for m in noown),
                    own["desk"], None, "Name an owner for each one, who approves who gets access; with no owner and no use, convert or remove it"), [m.address for m in noown])
    signin = [m for m in shared if m.enabled]
    if signin:
        add(Finding("SHARED-SIGNIN", "AMBER", "shared", "Shared mailboxes", f"{pl(len(signin), 'shared, room or equipment mailbox', 'shared, room or equipment mailboxes')} "
                    f"whose account can sign in: " + _list(m.address for m in signin) + "; anyone with the password can sign in, and MFA is rarely set on them",
                    own["desk"], None, "Block sign-in on these accounts (people use them through their own accounts with Full Access)"), [m.address for m in signin])
    gone = [p for p in d.permissions if p.user in box and not box[p.user].enabled]
    if gone:
        sendas = [p for p in gone if p.right == "SendAs"]
        add(Finding("ACCESS-LEAVER", "RED" if sendas else "AMBER", "shared", "Delegated access", f"{pl(len(gone), 'permission')} on {pl(len({p.mailbox for p in gone}), 'mailbox', 'mailboxes')} "
                    f"still held by {pl(len({p.user for p in gone}), 'person', 'people')} whose account is disabled"
                    + (f", {len(sendas)} of them Send As" if sendas else "") + ": "
                    + _list(f"{p.mailbox} ({who(p.user)}, {p.right})" for p in sorted(gone, key=lambda p: (p.right != "SendAs", p.mailbox))),
                    own["desk"], None, "Remove the permissions (Remove-MailboxPermission, Remove-RecipientPermission) and add the removal to the leaver checklist"),
            sorted({p.mailbox for p in gone}))

    # --- quotas
    full, near = [], []
    for m in d.mailboxes:
        q = m.quota if m.quota else s.shared_free_gb if (m.kind == "Shared" and not m.licensed) else None
        if m.size is None or not q:
            continue
        use = pct(m.size, q)
        if use >= s.quota_red_pct:
            full.append((m, use, q))
        elif use >= s.quota_amber_pct:
            near.append((m, use, q))
    for code, sev, xs in (("QUOTA-FULL", "RED", full), ("QUOTA-NEAR", "AMBER", near)):
        if xs:
            xs.sort(key=lambda x: -x[1])
            unlic = [m for m, _, _ in xs if m.kind == "Shared" and not m.licensed]
            add(Finding(code, sev, "quotas", "Mailbox quotas", f"{pl(len(xs), 'mailbox', 'mailboxes')} at {s.quota_red_pct if sev == 'RED' else s.quota_amber_pct:g} % of their quota or more"
                        + (" (they stop sending at 100 %)" if sev == "RED" else "") + ": " + _list(f"{m.address} {m.size:g} of {q:g} GB" for m, _, q in xs)
                        + (f"; {pl(len(unlic), 'unlicensed shared mailbox', 'unlicensed shared mailboxes')} cannot grow past {s.shared_free_gb:g} GB" if unlic else ""),
                        own["desk"], None, "Turn on the online archive with a retention policy that moves old mail, clean up with the person, "
                        "or give the mailbox a licence with a larger quota"), [m.address for m, _, _ in xs], 5 if sev == "RED" else 14)

    # --- tables, score and decisions
    perms = Counter(p.mailbox for p in d.permissions)
    rules = Counter(r.mailbox for r in d.inbox_rules if r.enabled)
    for m in sorted(d.mailboxes, key=lambda m: (not bad[m.address], m.kind, m.address)):
        rv.mailboxes.append({"mailbox": m.address, "name": m.name, "type": m.kind, "department": m.department, "sign_in": "yes" if m.enabled else "no",
                             "licensed": "yes" if m.licensed else "no", "owner": m.owner, "forward": m.forward, "inbox_rules": rules[m.address],
                             "delegates": perms[m.address], "size_gb": "" if m.size is None else m.size, "quota_gb": "" if m.quota is None else m.quota,
                             "findings": " ".join(sorted(bad[m.address]))})
    for t in sorted(d.transport_rules, key=lambda t: t.priority):
        codes = sorted({f.code for f in rv.findings if f.subject == t.name} | ({"TR-STALE"} if t in stale else set()) | ({"TR-UNDOCUMENTED"} if t in undoc else set()))
        rv.rules.append({"priority": t.priority, "rule": t.name, "state": "Enabled" if t.enabled else "Disabled", "mode": t.mode, "scl": t.scl,
                         "copies_to": " ".join(t.copies), "changed": f"{t.changed:%Y-%m-%d}" if t.changed else "", "comments": t.comments, "findings": " ".join(codes)})
    for c in d.connectors:
        codes = sorted({f.code for f in rv.findings if f.subject == c.name} | ({"CONN-NOTLS"} if c in notls else set()) | ({"CONN-UNUSED"} if c in idle else set()))
        rv.connectors.append({"connector": c.name, "direction": c.direction, "type": c.kind, "enabled": "yes" if c.enabled else "no",
                              "domains": " ".join(c.sender_domains if c.direction == "Inbound" else c.recipient_domains), "ips": " ".join(c.sender_ips or c.smarthosts),
                              "tls": ("required" if c.require_tls else "not required") if c.direction == "Inbound" else (c.tls or "none"),
                              "last_used": f"{c.last_used:%Y-%m-%d}" if c.last_used else "", "findings": " ".join(codes)})
    rv.total = len(d.mailboxes)
    rv.clean = sum(1 for m in d.mailboxes if not bad[m.address])
    rv.score = pct(rv.clean, rv.total) if rv.total else 100.0

    def has(*codes):
        return [f for f in rv.findings if f.code in codes]

    def dec(t, detail, owner, days):
        rv.decisions.append({"decision": t, "detail": detail, "owner": owner, "due": workday(datetime.combine(today + timedelta(days=days), time(17, 0)))})
    if has("RULE-HIDE"):
        dec("Investigate the mailboxes whose rules hide mail", "; ".join(f"{who(f.subject)}: rule '{f.text.split(chr(39))[1]}'" for f in has("RULE-HIDE")), own["security"], 1)
    if has("FWD-EXTERNAL", "RULE-FORWARD", "AUTOFWD-ON"):
        fw = has("FWD-EXTERNAL", "RULE-FORWARD")
        dec("Stop the external forwarding nobody approved", (f"{pl(len(fw), 'mailbox', 'mailboxes')} forwarding outside ({sum(1 for f in fw if f.severity == 'RED')} to personal "
            f"mail or from leavers)" if fw else "") + ("; " if fw and has("AUTOFWD-ON") else "") + "; ".join(f"policy {f.subject} allows it" for f in has("AUTOFWD-ON")),
            own["security"], 2)
    if has("CONN-OPEN", "CONN-NOTLS", "CONN-UNUSED"):
        part = [f"{f.subject}: " + ("accepts mail from any sender domain" if f.severity == "RED" else f"accepts mail from {f.text.split('mail from ')[1].split(',')[0]}")
                for f in has("CONN-OPEN")]
        part += [f"no TLS on {f.text.split(': ', 1)[1]}" for f in has("CONN-NOTLS")]
        part += [f"unused: {f.text.split(': ', 1)[1]}" for f in has("CONN-UNUSED")]
        dec("Close the connectors that accept mail from anyone, and require TLS", "; ".join(part), own["messaging"], 7)
    if has("TR-BYPASS", "TR-COPY", "TR-STALE", "TR-UNDOCUMENTED"):
        dec("Fix the transport rules that skip the spam filter or copy mail out", "; ".join(
            f"{f.subject}: " + ("skips the spam filter" if f.code == "TR-BYPASS" else "copies mail outside" if f.code == "TR-COPY" else f.text.split(':')[0])
            for f in has("TR-BYPASS", "TR-COPY", "TR-STALE", "TR-UNDOCUMENTED")), own["messaging"], 7)
    if has("SHARED-NO-OWNER", "SHARED-SIGNIN", "ACCESS-LEAVER"):
        dec("Give every shared mailbox an owner, block its sign-in and remove the leavers' access", "; ".join(f.text.split(':')[0] for f in has("SHARED-NO-OWNER", "SHARED-SIGNIN", "ACCESS-LEAVER")),
            own["desk"], 14)
    if has("QUOTA-FULL", "QUOTA-NEAR"):
        dec("Deal with the mailboxes about to reach their quota", "; ".join(f.text.split(':')[0] for f in has("QUOTA-FULL", "QUOTA-NEAR")), own["desk"], 5)

    red = any(f.severity == "RED" for f in rv.findings)
    amber = any(f.severity == "AMBER" for f in rv.findings)
    rv.status = "RED" if red or rv.score < s.score_red else "AMBER" if amber or rv.score < s.score_amber else "GREEN"
    rv.findings.sort(key=lambda f: (SEV[f.severity], list(AREAS).index(f.area), f.code, f.subject))
    return rv


def summary(d: Data, rv: Review) -> dict:
    inside = d.internal()
    allowed = {x.lower() for x in d.settings.allowed_forward_domains}
    ext = {m.address for m in d.mailboxes if m.forward and domain(m.forward) not in inside | allowed}
    ext |= {r.mailbox for r in d.inbox_rules if r.enabled and any(domain(a) not in inside | allowed for a in r.to)}
    return {"status": rv.status, "score": rv.score, "previous": d.settings.previous_score, "mailboxes": rv.total, "clean": rv.clean,
            "shared": sum(1 for m in d.mailboxes if m.kind == "Shared"), "forwarding": len(ext), "inbox_rules": sum(1 for r in d.inbox_rules if r.enabled),
            "transport_rules": len(d.transport_rules), "connectors": len(d.connectors),
            "red": sum(1 for f in rv.findings if f.severity == "RED"), "amber": sum(1 for f in rv.findings if f.severity == "AMBER"), "decisions": len(rv.decisions)}
