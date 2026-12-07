import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest

from mailflow import simulate
from mailflow.checks import review, summary, wide
from mailflow.cli import OUTPUTS, run
from mailflow.model import addresses, gb, load

NOW = datetime(2026, 12, 7, 18, 0)
D = "corp.example"
MH = ["Mailbox", "DisplayName", "RecipientTypeDetails", "Department", "AccountEnabled", "Licensed", "ForwardingSmtpAddress", "DeliverToMailboxAndForward",
      "SizeGB", "QuotaGB", "Owner"]


def mb(name, kind="UserMailbox", enabled=True, licensed=True, fwd="", size=1.0, quota=100, owner="", dept="Sales"):
    return [f"{name}@{D}", name.title(), kind, dept, str(enabled), str(licensed), fwd, "False", size, quota, owner]


def write(folder: Path, mailboxes, permissions=None, inbox=None, transport=None, connectors=None, policies=None, settings=None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    files = (("mailboxes.csv", MH, mailboxes), ("permissions.csv", ["Mailbox", "User", "AccessRights"], permissions),
             ("inbox_rules.csv", ["Mailbox", "Name", "Enabled", "ForwardTo", "RedirectTo", "DeleteMessage", "MoveToFolder", "SubjectOrBodyContainsWords"], inbox),
             ("transport_rules.csv", ["Priority", "Name", "State", "Mode", "SetSCL", "SenderDomainIs", "SenderIpRanges", "BlindCopyTo", "Comments", "WhenChanged"], transport),
             ("connectors.csv", ["Name", "Direction", "ConnectorType", "Enabled", "SenderDomains", "SenderIPAddresses", "RequireTls", "RestrictDomainsToIPAddresses",
                                 "RestrictDomainsToCertificate", "TlsSettings", "SmartHosts", "RecipientDomains", "LastUsed"], connectors),
             ("policies.csv", ["Name", "AutoForwardingMode", "AppliesTo"], policies))
    for name, header, rows in files:
        if rows is None:
            continue
        with (folder / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
    (folder / "settings.json").write_text(json.dumps({"organisation": "Test", "review": NOW.strftime("%Y-%m-%d %H:%M:%S"), "internal_domains": [D],
                                                      "allowed_forward_domains": ["partner.example"], **(settings or {})}), encoding="utf-8")
    return folder


def codes(rv):
    return [f.code for f in rv.findings]


def staff(n=10):
    return [mb(f"user{i}") for i in range(n)]


def test_model_helpers():
    assert gb("49.2") == 49.2 and gb("49,2") == 49.2 and gb("2 GB (2,147,483,648 bytes)") == 2.0 and gb("1.5 TB") == 1536.0 and gb("Unlimited") is None
    assert gb("512 MB") == 0.5 and gb("") is None
    assert addresses('ana@x.com; "Bea" [SMTP:bea@y.com]') == ["ana@x.com", "bea@y.com"]
    assert wide(["10.0.0.0/16", "10.1.1.0/24", "192.168.1.5/32", "*"], 24) == ["10.0.0.0/16", "*"]


def test_clean_tenant_has_no_findings(tmp_path):
    shared = mb("sales", "SharedMailbox", enabled=False, licensed=False, quota="", size=3, owner=f"user0@{D}")
    rv = review(load(write(tmp_path, staff() + [shared], [[f"sales@{D}", f"user1@{D}", "FullAccess"]],
                           [[f"user2@{D}", "Newsletters", "True", "", "", "False", "Newsletters", ""]],
                           [[0, "Disclaimer", "Enabled", "Enforce", "", "", "", "", "Legal", "2025-01-01"]],
                           [["Bank", "Inbound", "Partner", "True", "bank.example", "198.51.100.1", "True", "True", "False", "", "", "", "2026-12-06"]],
                           [["Default", "Automatic", ""]])))
    assert rv.findings == [] and rv.status == "GREEN" and rv.score == 100.0 and rv.decisions == []


def test_mailbox_forwarding(tmp_path):
    rows = staff(4) + [mb("left", enabled=False, fwd="left@partnerco.example"), mb("home", fwd="home@gmail.com"), mb("vendor", fwd="x@other.example"),
                       mb("ok", fwd="ops@partner.example"), mb("inside", fwd=f"user1@{D}")]
    rv = review(load(write(tmp_path, rows)))
    f = {x.subject.split("@")[0]: x for x in rv.findings if x.code == "FWD-EXTERNAL"}
    assert set(f) == {"left", "home", "vendor"}                    # approved partners and internal addresses are fine
    assert f["left"].severity == "RED" and "has left" in f["left"].text
    assert f["home"].severity == "RED" and "personal mail" in f["home"].text and f["vendor"].severity == "AMBER"


def test_auto_forwarding_policy(tmp_path):
    rv = review(load(write(tmp_path, staff(), policies=[["Default", "On", ""], ["Sales", "On", "Sales group"], ["Other", "Off", ""]])))
    f = [x for x in rv.findings if x.code == "AUTOFWD-ON"]
    assert [(x.subject, x.severity) for x in f] == [("Default", "RED"), ("Sales", "AMBER")]


def test_inbox_rules_that_hide_or_forward(tmp_path):
    rules = [[f"user1@{D}", ".", "True", "pay@outlook.com", "", "False", "RSS Feeds", "invoice;IBAN"],
             [f"user2@{D}", "x", "True", "", "", "True", "", "transferencia"],
             [f"user3@{D}", "home", "True", "", "me@gmail.com", "False", "", ""],
             [f"user4@{D}", "carrier", "True", "claims@carrier.example", "", "False", "", ""],
             [f"user5@{D}", "off", "False", "me@gmail.com", "", "False", "", ""],
             [f"user6@{D}", "colleague", "True", f"user7@{D}", "", "False", "Archive", ""]]
    rv = review(load(write(tmp_path, staff(), inbox=rules)))
    hide = {x.subject.split("@")[0]: x for x in rv.findings if x.code == "RULE-HIDE"}
    assert set(hide) == {"user1", "user2"} and "moves it to RSS Feeds" in hide["user1"].text and "deletes it" in hide["user2"].text
    assert all(x.severity == "RED" for x in hide.values()) and (hide["user1"].due - NOW).days <= 1
    fwd = {x.subject.split("@")[0]: x.severity for x in rv.findings if x.code == "RULE-FORWARD"}
    assert fwd == {"user3": "RED", "user4": "AMBER"}               # disabled rules and internal forwarding are fine
    assert rv.decisions[0]["decision"].startswith("Investigate the mailboxes whose rules hide mail")


def test_transport_rules(tmp_path):
    tr = [[0, "Bank skip spam", "Enabled", "Enforce", "-1", "bank.example", "", "", "", "2021-03-09"],
          [1, "Tool skip spam", "Enabled", "Enforce", "-1", "", "203.0.113.0/27", "", "Newsletter tool", "2025-05-20"],
          [2, "Old archive", "Enabled", "Enforce", "", "", "", "journal@archiver.example", "Vendor", "2020-10-02"],
          [3, "Copy inside", "Enabled", "Enforce", "", "", "", f"audit@{D}", "Audit", "2024-01-01"],
          [4, "Old test", "Enabled", "Audit", "", "", "", "", "DLP test", "2025-01-01"],
          [5, "Recent test", "Enabled", "Audit", "", "", "", "", "DLP test", "2026-11-20"],
          [6, "Old off", "Disabled", "Enforce", "-1", "x.example", "", "", "", "2022-01-01"]]
    rv = review(load(write(tmp_path, staff(), transport=tr)))
    by = {(x.code, x.subject): x for x in rv.findings}
    assert by[("TR-BYPASS", "Bank skip spam")].severity == "RED" and "easy to forge" in by[("TR-BYPASS", "Bank skip spam")].text
    assert by[("TR-BYPASS", "Tool skip spam")].severity == "AMBER" and ("TR-BYPASS", "Old off") not in by   # a disabled rule bypasses nothing
    assert ("TR-COPY", "Old archive") in by and ("TR-COPY", "Copy inside") not in by
    stale = by[("TR-STALE", "Transport rules")].text
    assert "Old test" in stale and "Old off" in stale and "Recent test" not in stale
    assert by[("TR-UNDOCUMENTED", "Transport rules")].text.startswith("1 enabled rule with no comment saying why it exists")


def test_connectors(tmp_path):
    cs = [["Open partner", "Inbound", "Partner", "True", "*", "", "False", "False", "False", "", "", "", "2026-12-01"],
          ["Locked partner", "Inbound", "Partner", "True", "*", "", "True", "False", "True", "", "", "", "2026-12-01"],
          ["Relay", "Inbound", "OnPremises", "True", "", "10.20.0.0/16", "False", "False", "False", "", "", "", "2026-12-07"],
          ["Printers", "Inbound", "OnPremises", "True", "", "10.30.1.0/26", "False", "False", "False", "", "", "", "2026-12-07"],
          ["To carrier", "Outbound", "Partner", "True", "", "", "", "", "", "", "mx.carrier.example", "carrier.example", "2026-12-07"],
          ["Old relay", "Inbound", "OnPremises", "True", "", "192.168.1.5/32", "False", "False", "False", "", "", "", "2026-03-02"],
          ["Trial", "Outbound", "Partner", "False", "", "", "", "", "", "CertificateValidation", "x.example", "*", ""]]
    rv = review(load(write(tmp_path, staff(), connectors=cs)))
    by = {(x.code, x.subject): x for x in rv.findings}
    assert by[("CONN-OPEN", "Open partner")].severity == "RED" and ("CONN-OPEN", "Locked partner") not in by
    assert by[("CONN-OPEN", "Relay")].severity == "AMBER" and ("CONN-OPEN", "Printers") not in by
    assert "To carrier (outbound)" in by[("CONN-NOTLS", "Partner connectors")].text
    assert "Old relay (last mail 02 Mar 2026)" in by[("CONN-UNUSED", "Connectors")].text and "Trial (disabled)" in by[("CONN-UNUSED", "Connectors")].text


def test_shared_mailboxes_and_leavers(tmp_path):
    rows = staff(3) + [mb("gone", enabled=False),
                       mb("finance", "SharedMailbox", enabled=False, licensed=False, quota="", owner=f"user0@{D}"),
                       mb("events", "SharedMailbox", enabled=False, licensed=False, quota=""),
                       mb("payroll", "SharedMailbox", enabled=True, licensed=False, quota="", owner=f"gone@{D}"),
                       mb("room1", "RoomMailbox", enabled=True, licensed=False, quota="")]
    perms = [[f"finance@{D}", f"gone@{D}", "FullAccess"], [f"payroll@{D}", f"gone@{D}", "SendAs"], [f"finance@{D}", f"user1@{D}", "FullAccess"]]
    rv = review(load(write(tmp_path, rows, perms)))
    by = {x.code: x for x in rv.findings}
    assert "events@" in by["SHARED-NO-OWNER"].text and "payroll@" in by["SHARED-NO-OWNER"].text and "finance@" not in by["SHARED-NO-OWNER"].text
    assert "1 owned by someone who has left" in by["SHARED-NO-OWNER"].text
    assert by["SHARED-SIGNIN"].text.startswith("2 shared, room or equipment mailboxes")
    assert by["ACCESS-LEAVER"].severity == "RED" and "2 permissions on 2 mailboxes" in by["ACCESS-LEAVER"].text and "1 of them Send As" in by["ACCESS-LEAVER"].text


def test_quotas(tmp_path):
    rows = staff(3) + [mb("full", size=1.97, quota=2), mb("near", size=88, quota=100), mb("fine", size=50, quota=100),
                       mb("bigshared", "SharedMailbox", enabled=False, licensed=False, quota="", size=48.9, owner=f"user0@{D}"),
                       mb("unknown", size=30, quota="")]
    rv = review(load(write(tmp_path, rows)))
    by = {x.code: x for x in rv.findings}
    assert by["QUOTA-FULL"].severity == "RED" and "full@" in by["QUOTA-FULL"].text and "bigshared@" in by["QUOTA-FULL"].text
    assert "cannot grow past 50 GB" in by["QUOTA-FULL"].text and "near@" in by["QUOTA-NEAR"].text and "fine@" not in by["QUOTA-NEAR"].text


def test_score_status_and_other_column_names(tmp_path):
    rows = staff(19) + [mb("home", fwd="home@gmail.com")]
    rv = review(load(write(tmp_path / "a", rows)))
    assert rv.score == 95.0 and rv.status == "RED"
    f = tmp_path / "b"
    f.mkdir()
    (f / "mailboxes.csv").write_text("PrimarySmtpAddress;RecipientTypeDetails;ForwardingSmtpAddress;TotalItemSizeGB;ProhibitSendQuota\n"
                                     f"smtp:ana@{D};UserMailbox;smtp:ana@yahoo.es;1,5;2 GB (2,147,483,648 bytes)\n", encoding="utf-8")
    d = load(f)
    assert d.mailboxes[0].forward == "ana@yahoo.es" and d.mailboxes[0].size == 1.5 and d.mailboxes[0].quota == 2.0 and d.sources == {"mailboxes.csv": 1}
    with pytest.raises(FileNotFoundError):
        load(tmp_path / "nothing")


def test_demo_end_to_end(tmp_path):
    simulate.write(tmp_path / "data")
    sm = run(tmp_path / "data", tmp_path / "out")
    for name in OUTPUTS:
        assert (tmp_path / "out" / name).stat().st_size > 0
    assert sm["status"] == "RED" and sm["mailboxes"] == 382 and sm["clean"] == 337 and sm["forwarding"] == 7
    assert sm["red"] == 11 and sm["amber"] == 12 and sm["decisions"] == 6
    got = (tmp_path / "out" / "findings.csv").read_text(encoding="utf-8")
    for code in ("FWD-EXTERNAL", "AUTOFWD-ON", "RULE-HIDE", "RULE-FORWARD", "TR-BYPASS", "TR-COPY", "TR-STALE", "TR-UNDOCUMENTED", "CONN-OPEN", "CONN-NOTLS",
                 "CONN-UNUSED", "SHARED-NO-OWNER", "SHARED-SIGNIN", "ACCESS-LEAVER", "QUOTA-FULL", "QUOTA-NEAR"):
        assert code in got
    assert "Decisions" in (tmp_path / "out" / "mail-pack.md").read_text(encoding="utf-8")
    d = load(tmp_path / "data")
    assert summary(d, review(d))["score"] == 88.2


def test_demo_is_deterministic(tmp_path):
    def digest(folder):
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(simulate.write(folder).iterdir())}
    assert digest(tmp_path / "a") == digest(tmp_path / "b")
