"""Loading: the mailboxes with their type, account state, forwarding, size and quota (mailboxes.csv), the delegated
permissions (permissions.csv), the inbox rules (inbox_rules.csv), the transport rules (transport_rules.csv), the
inbound and outbound connectors (connectors.csv), the outbound spam policies (policies.csv) and the review settings
(settings.json). Forgiving column names (Exchange Online PowerShell names are accepted). mailboxes.csv is required."""
from __future__ import annotations

import csv
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

MAILBOX_ALIASES = {
    "mailbox": ["Mailbox", "PrimarySmtpAddress", "UserPrincipalName", "Address"],
    "name": ["DisplayName", "Name"],
    "type": ["Type", "RecipientTypeDetails"],
    "department": ["Department"],
    "enabled": ["AccountEnabled", "Enabled", "SignInAllowed"],
    "licensed": ["Licensed", "IsLicensed"],
    "forward": ["ForwardingSmtpAddress", "ForwardingAddress", "ForwardTo"],
    "keep": ["DeliverToMailboxAndForward", "KeepCopy"],
    "size": ["SizeGB", "TotalItemSizeGB", "Size (GB)"],
    "quota": ["QuotaGB", "ProhibitSendQuotaGB", "ProhibitSendQuota"],
    "owner": ["Owner", "ManagedBy", "CustomAttribute1"],
}
PERMISSION_ALIASES = {"mailbox": ["Mailbox", "Identity"], "user": ["User", "Trustee", "Delegate"], "right": ["Right", "AccessRights", "Permission"]}
INBOX_ALIASES = {
    "mailbox": ["Mailbox", "MailboxOwnerId", "Identity"], "rule": ["Rule", "Name"], "enabled": ["Enabled"],
    "forward": ["ForwardTo"], "redirect": ["RedirectTo"], "attach": ["ForwardAsAttachmentTo"],
    "delete": ["DeleteMessage"], "move": ["MoveToFolder"], "words": ["Words", "SubjectOrBodyContainsWords", "SubjectContainsWords"],
}
TRANSPORT_ALIASES = {
    "name": ["Name"], "state": ["State"], "mode": ["Mode"], "priority": ["Priority"], "scl": ["SetSCL", "SCL"],
    "sender_domain": ["SenderDomainIs", "SenderDomain"], "sender_ip": ["SenderIpRanges", "SenderIPRanges"],
    "redirect": ["RedirectMessageTo"], "bcc": ["BlindCopyTo"], "add": ["AddToRecipients"],
    "comments": ["Comments", "Comment"], "changed": ["WhenChanged", "LastModified", "Changed"],
}
CONNECTOR_ALIASES = {
    "name": ["Name"], "direction": ["Direction"], "type": ["Type", "ConnectorType"], "enabled": ["Enabled"],
    "sender_domains": ["SenderDomains"], "sender_ips": ["SenderIPAddresses", "SenderIpAddresses"], "require_tls": ["RequireTls", "RequireTLS"],
    "restrict_ips": ["RestrictDomainsToIPAddresses"], "restrict_cert": ["RestrictDomainsToCertificate"],
    "tls": ["TlsSettings", "TLSSettings"], "smarthosts": ["SmartHosts"], "recipient_domains": ["RecipientDomains"],
    "last_used": ["LastUsed", "LastMessage"], "comment": ["Comment", "Comments"],
}
POLICY_ALIASES = {"name": ["Name", "Identity"], "mode": ["AutoForwardingMode"], "applies": ["AppliesTo", "Recipients", "SenderDomains", "Groups"]}
FILES = {"mailboxes.csv": "Mailboxes", "permissions.csv": "Permissions", "inbox_rules.csv": "Inbox rules", "transport_rules.csv": "Transport rules",
         "connectors.csv": "Connectors", "policies.csv": "Outbound spam policies"}
FREE_MAIL = ["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.es", "live.com", "yahoo.com", "yahoo.es", "icloud.com",
             "me.com", "aol.com", "gmx.com", "gmx.es", "proton.me", "protonmail.com", "mail.com", "yandex.com", "zoho.com"]
HIDDEN_FOLDERS = ["RSS Feeds", "RSS Subscriptions", "Conversation History", "Archive", "Deleted Items", "Junk Email", "Notes"]


def _norm(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s).strip()


def yes(v) -> bool:
    return _norm(v) in {"yes", "y", "true", "1", "x", "on", "enabled"}


def parse_dt(v) -> datetime | None:
    s = str(v or "").strip().replace("Z", "")
    if "." in s and ("T" in s or ":" in s):
        s = s.split(".")[0]
    s = re.sub(r"[+-]\d\d:?\d\d$", "", s) if "T" in s else s
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def gb(v) -> float | None:
    """'49.2', '49,2', '49.2 GB (52,828,000,000 bytes)', '2 GB', '1.5 TB', 'Unlimited' or '' -> gigabytes (None when unknown)."""
    s = str(v or "").strip()
    if not s or _norm(s).startswith("unlimited"):
        return None
    m = re.search(r"\(([\d,.]+) bytes\)", s)
    if m:
        return round(int(re.sub(r"[,.]", "", m.group(1))) / 1024 ** 3, 2)
    m = re.match(r"([\d.,]+)\s*([KMGT]?B)?", s, re.I)
    if not m:
        return None
    num = float(m.group(1).replace(",", ".")) if m.group(1).count(",") == 1 and "." not in m.group(1) else float(m.group(1).replace(",", ""))
    unit = (m.group(2) or "GB").upper()
    return round(num * {"KB": 1 / 1024 ** 2, "MB": 1 / 1024, "GB": 1, "TB": 1024, "B": 1 / 1024 ** 3}[unit], 2)


def addresses(v) -> list[str]:
    """'a@x.com; "Ana" [SMTP:b@y.com]', 'smtp:c@z.com' -> ['a@x.com', 'b@y.com', 'c@z.com']"""
    return [a.lower() for a in re.findall(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+", str(v or ""))]


def items(v) -> list[str]:
    return [x.strip() for x in re.split(r"[;|\n]", str(v or "")) if x.strip() and x.strip() not in ("{}", "[]")]


def domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


@dataclass
class Mailbox:
    address: str
    name: str = ""
    kind: str = "User"           # User, Shared, Room, Equipment
    department: str = ""
    enabled: bool = True
    licensed: bool = True
    forward: str = ""
    keep: bool = False
    size: float | None = None
    quota: float | None = None
    owner: str = ""


@dataclass
class Permission:
    mailbox: str
    user: str
    right: str


@dataclass
class InboxRule:
    mailbox: str
    name: str
    enabled: bool = True
    to: list[str] = field(default_factory=list)
    delete: bool = False
    move: str = ""
    words: list[str] = field(default_factory=list)


@dataclass
class TransportRule:
    name: str
    enabled: bool = True
    mode: str = "Enforce"
    priority: int = 0
    scl: str = ""
    sender_domains: list[str] = field(default_factory=list)
    sender_ips: list[str] = field(default_factory=list)
    copies: list[str] = field(default_factory=list)
    comments: str = ""
    changed: datetime | None = None


@dataclass
class Connector:
    name: str
    direction: str = "Inbound"
    kind: str = "Partner"
    enabled: bool = True
    sender_domains: list[str] = field(default_factory=list)
    sender_ips: list[str] = field(default_factory=list)
    require_tls: bool = False
    restrict_ips: bool = False
    restrict_cert: bool = False
    tls: str = ""
    smarthosts: list[str] = field(default_factory=list)
    recipient_domains: list[str] = field(default_factory=list)
    last_used: datetime | None = None
    comment: str = ""


@dataclass
class Policy:
    name: str
    mode: str = "Automatic"
    applies: str = ""


@dataclass
class Settings:
    organisation: str = "Your organisation"
    review: datetime = field(default_factory=datetime.now)
    internal_domains: list = field(default_factory=list)      # empty: the domains of the mailboxes
    allowed_forward_domains: list = field(default_factory=list)  # partners that mail may be forwarded to
    free_mail: list = field(default_factory=lambda: list(FREE_MAIL))
    hidden_folders: list = field(default_factory=lambda: list(HIDDEN_FOLDERS))
    quota_amber_pct: float = 85.0
    quota_red_pct: float = 95.0
    shared_free_gb: float = 50.0       # a shared mailbox above this needs a licence
    stale_rule_days: int = 180         # disabled or test-mode transport rules older than this
    unused_connector_days: int = 90
    wide_range_bits: int = 24          # an inbound IP range wider than /24 counts as open
    score_amber: float = 95.0
    score_red: float = 90.0
    previous_score: float | None = None
    owners: dict = field(default_factory=lambda: {"security": "Security team", "messaging": "Messaging team", "desk": "Service desk lead"})


@dataclass
class Data:
    mailboxes: list[Mailbox]
    permissions: list[Permission] = field(default_factory=list)
    inbox_rules: list[InboxRule] = field(default_factory=list)
    transport_rules: list[TransportRule] = field(default_factory=list)
    connectors: list[Connector] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)
    sources: dict = field(default_factory=dict)

    def internal(self) -> set[str]:
        return {x.lower() for x in self.settings.internal_domains} or {domain(m.address) for m in self.mailboxes if domain(m.address)}


def _read(path: Path) -> list[dict]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    lines = [ln for ln in text.splitlines() if not ln.startswith("#TYPE")]       # Export-Csv -NoTypeInformation not used
    head = lines[0] if lines else ""
    delim = "," if head.count(",") >= head.count(";") else ";"
    return list(csv.DictReader(lines, delimiter=delim))


def _rows(path: Path, aliases: dict) -> list[dict]:
    rows = _read(path)
    fields = list(rows[0].keys()) if rows else []
    lower = {_norm(f): f for f in fields if f}
    pick = {}
    for k, names in aliases.items():
        for n in names:
            if _norm(n) in lower:
                pick[k] = lower[_norm(n)]
                break
    return [{k: str(r.get(col) or "").strip() for k, col in pick.items()} for r in rows]


def _settings(path: Path) -> Settings:
    s = Settings()
    if not path.exists():
        return s
    for k, v in json.loads(path.read_text(encoding="utf-8")).items():
        if k == "review":
            s.review = parse_dt(v) or s.review
        elif k == "owners" and isinstance(v, dict):
            s.owners.update(v)
        elif hasattr(s, k):
            setattr(s, k, v)
    return s


def _kind(v: str) -> str:
    n = _norm(v)
    return "Shared" if "shared" in n else "Room" if "room" in n else "Equipment" if "equip" in n else "User"


def _int(v) -> int:
    try:
        return int(float(str(v).strip() or 0))
    except ValueError:
        return 0


def load(folder: Path) -> Data:
    folder = Path(folder)
    if not (folder / "mailboxes.csv").exists():
        raise FileNotFoundError(f"{folder / 'mailboxes.csv'} not found: see docs/data-format.md")
    d = Data(mailboxes=[], settings=_settings(folder / "settings.json"))
    for r in _rows(folder / "mailboxes.csv", MAILBOX_ALIASES):
        a = addresses(r.get("mailbox"))
        if not a:
            continue
        fwd = addresses(r.get("forward"))
        d.mailboxes.append(Mailbox(a[0], r.get("name", ""), _kind(r.get("type", "")), r.get("department", ""),
                                   yes(r["enabled"]) if r.get("enabled") else True, yes(r["licensed"]) if r.get("licensed") else True,
                                   fwd[0] if fwd else "", yes(r.get("keep")), gb(r.get("size")), gb(r.get("quota")),
                                   (addresses(r.get("owner")) or [""])[0]))
    d.sources = {"mailboxes.csv": len(d.mailboxes)}
    f = folder / "permissions.csv"
    if f.exists():
        for r in _rows(f, PERMISSION_ALIASES):
            m, u = addresses(r.get("mailbox")), addresses(r.get("user"))
            for right in items(r.get("right")) or [""]:
                if m and u and _norm(right) in ("fullaccess", "sendas", "sendonbehalf"):
                    d.permissions.append(Permission(m[0], u[0], {"fullaccess": "FullAccess", "sendas": "SendAs"}.get(_norm(right), "SendOnBehalf")))
        d.sources["permissions.csv"] = len(d.permissions)
    f = folder / "inbox_rules.csv"
    if f.exists():
        for r in _rows(f, INBOX_ALIASES):
            m = addresses(r.get("mailbox"))
            if m:
                d.inbox_rules.append(InboxRule(m[0], r.get("rule", ""), yes(r["enabled"]) if r.get("enabled") else True,
                                               addresses(r.get("forward")) + addresses(r.get("redirect")) + addresses(r.get("attach")),
                                               yes(r.get("delete")), r.get("move", "").split("\\")[-1].strip(), items(r.get("words"))))
        d.sources["inbox_rules.csv"] = len(d.inbox_rules)
    f = folder / "transport_rules.csv"
    if f.exists():
        for r in _rows(f, TRANSPORT_ALIASES):
            if r.get("name"):
                d.transport_rules.append(TransportRule(r["name"], _norm(r.get("state", "enabled")) != "disabled", r.get("mode") or "Enforce", _int(r.get("priority")),
                                                       r.get("scl", ""), [x.lower() for x in items(r.get("sender_domain"))], items(r.get("sender_ip")),
                                                       addresses(r.get("redirect")) + addresses(r.get("bcc")) + addresses(r.get("add")),
                                                       r.get("comments", ""), parse_dt(r.get("changed"))))
        d.sources["transport_rules.csv"] = len(d.transport_rules)
    f = folder / "connectors.csv"
    if f.exists():
        for r in _rows(f, CONNECTOR_ALIASES):
            if r.get("name"):
                d.connectors.append(Connector(r["name"], "Outbound" if "out" in _norm(r.get("direction")) else "Inbound",
                                              "OnPremises" if "prem" in _norm(r.get("type")) else "Partner", yes(r["enabled"]) if r.get("enabled") else True,
                                              [x.lower() for x in items(r.get("sender_domains"))], items(r.get("sender_ips")), yes(r.get("require_tls")),
                                              yes(r.get("restrict_ips")), yes(r.get("restrict_cert")), r.get("tls", ""), items(r.get("smarthosts")),
                                              [x.lower() for x in items(r.get("recipient_domains"))], parse_dt(r.get("last_used")), r.get("comment", "")))
        d.sources["connectors.csv"] = len(d.connectors)
    f = folder / "policies.csv"
    if f.exists():
        for r in _rows(f, POLICY_ALIASES):
            if r.get("name"):
                d.policies.append(Policy(r["name"], r.get("mode") or "Automatic", r.get("applies", "")))
        d.sources["policies.csv"] = len(d.policies)
    return d
