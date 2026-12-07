"""Command line: `demo` writes the fictional Northwind Traders data to sample_data/ and builds the outputs;
`review` runs on your own files."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report, simulate
from .checks import pl, review, summary
from .model import load

OUTPUTS = ("report.html", "mail-pack.md", "mailboxes.csv", "transport-rules.csv", "connectors.csv", "findings.csv", "actions.csv")


def run(data: Path, out: Path, title: str | None = None) -> dict:
    d = load(data)
    rv = review(d)
    title = title or f"{d.settings.organisation} · Exchange Online mail flow review"
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(report.render_html(d, rv, title), encoding="utf-8")
    (out / "mail-pack.md").write_text(report.pack_md(d, rv, title), encoding="utf-8")
    report.write_csv(out / "mailboxes.csv", rv.mailboxes, ["mailbox", "name", "type", "department", "sign_in", "licensed", "owner", "forward", "inbox_rules",
                                                           "delegates", "size_gb", "quota_gb", "findings"])
    report.write_csv(out / "transport-rules.csv", rv.rules, ["priority", "rule", "state", "mode", "scl", "copies_to", "changed", "comments", "findings"])
    report.write_csv(out / "connectors.csv", rv.connectors, ["connector", "direction", "type", "enabled", "domains", "ips", "tls", "last_used", "findings"])
    report.write_findings(rv, out / "findings.csv")
    report.write_actions(rv, out / "actions.csv")
    return summary(d, rv)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mailflow", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    dm = sub.add_parser("demo", help="write the fictional data to sample_data/ and build the outputs")
    dm.add_argument("--data", type=Path, default=Path("sample_data"))
    dm.add_argument("--out", type=Path, default=Path("output"))
    rv = sub.add_parser("review", help="build the outputs from your own files")
    rv.add_argument("data", type=Path, help="folder with mailboxes.csv, and optionally permissions.csv, inbox_rules.csv, transport_rules.csv, "
                                            "connectors.csv, policies.csv and settings.json")
    rv.add_argument("--out", type=Path, default=Path("output"))
    rv.add_argument("--title", help="title of the report and the pack")
    a = p.parse_args(argv)
    try:
        if a.cmd == "demo":
            simulate.write(a.data)
            sm = run(a.data, a.out)
        else:
            sm = run(a.data, a.out, a.title)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{sm['status']}: {sm['score']} % of mailboxes with nothing to fix ({sm['clean']} of {sm['mailboxes']}), {pl(sm['forwarding'], 'mailbox', 'mailboxes')} "
          f"forwarding outside, {sm['red']} red and {sm['amber']} amber findings, {pl(sm['decisions'], 'decision')}")
    print(f"outputs in {a.out}/: {', '.join(OUTPUTS)}")
    return 0
