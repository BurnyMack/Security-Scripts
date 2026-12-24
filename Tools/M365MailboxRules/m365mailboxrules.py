#!/usr/bin/env python3
"""
Find forwarding and hiding inbox rules and risky consents in M365 audit logs.

Usage:
    python Tools/M365MailboxRules/m365mailboxrules.py AuditLog.csv
    python Tools/M365MailboxRules/m365mailboxrules.py audit.json --internal-domain example.com

Requirements:
    secscripts (pip install -e .).

Reads a Microsoft Purview audit search export (CSV with an AuditData column) or
the output of Search-UnifiedAuditLog saved as JSON, offline.
"""

import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts.findings import finding, parse_time  # noqa: E402
from secscripts.records import load_records  # noqa: E402
from secscripts.safeio import InputError, parse_json  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "m365mailboxrules"
RULE_OPERATIONS = {"new-inboxrule", "set-inboxrule", "updateinboxrules", "set-mailbox",
                   "new-transportrule", "set-transportrule"}  # fmt: skip
FORWARD = ("forwardto", "redirectto", "forwardasattachmentto", "forwardingsmtpaddress",
           "forwardingaddress", "redirectmessageto", "blindcopyto", "copyto",
           "addtorecipients")  # fmt: skip
HIDING_FOLDERS = ("rss", "conversation history", "deleted items", "junk", "archive")
KEYWORDS = re.compile(r"invoice|payment|bank|password|security|phish|hack|suspicious|payroll", re.I)
_ADDRESS = re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+")
RISKY_SCOPES = re.compile(
    r"Mail\.(?:Read|ReadWrite|Send)|full_access_as_app|Files\.ReadWrite\.All"
    r"|Directory\.ReadWrite\.All|EWS\.AccessAsUser\.All",
    re.I,
)


def audit_events(records, name):
    """Unwrap ``AuditData`` (a JSON string) when the export has one."""
    for record in records:
        data = record.get("AuditData", record)
        if isinstance(data, str):
            data = parse_json(data, name)
        if isinstance(data, dict) and data.get("Operation"):
            yield data


def parameters(event):
    """Rule settings from ``Parameters`` or ``OperationProperties``."""
    values = {}
    for key in ("Parameters", "OperationProperties"):
        for item in event.get(key) or []:
            if isinstance(item, dict):
                values[str(item.get("Name", "")).lower()] = str(item.get("Value", ""))
    return values


def check_rule(event, internal, add):
    settings = parameters(event)
    user = str(event.get("UserId", "?"))
    domains = set(internal) or ({user.rsplit("@", 1)[1].lower()} if "@" in user else set())
    rule = settings.get("name") or settings.get("rulename") or "(unnamed)"
    # An admin changing someone else's mailbox: name the mailbox, not just them.
    mailbox = settings.get("identity", "")
    if str(event.get("Operation", "")).lower() == "set-mailbox" and mailbox:
        user = f"{user} on mailbox {mailbox}"
    actions = settings.get("ruleactions", "")

    targets = " ".join(settings.get(name, "") for name in FORWARD)
    if "forward" in actions.lower() or "redirect" in actions.lower():
        targets += " " + actions
    outside = sorted(
        {a.lower() for a in _ADDRESS.findall(targets)
         if a.rsplit("@", 1)[1].lower() not in domains}
    )  # fmt: skip
    if outside:
        add("high", "external-forwarding", f"{user}: mail forwarded to {', '.join(outside)}",
            event, user=user, rule=rule, targets=outside)  # fmt: skip

    deletes = settings.get("deletemessage", "").lower() == "true" or "delete" in actions.lower()
    folder = settings.get("movetofolder", "").lower()
    if not folder and "move" in actions.lower():
        folder = actions.lower()
    hidden = any(part in folder for part in HIDING_FOLDERS)
    if deletes or hidden:
        words = " ".join(v for k, v in settings.items() if "contains" in k)
        severity = "high" if KEYWORDS.search(words) else "medium"
        what = "deletes mail" if deletes else f"moves mail to {folder[:100]}"
        add(severity, "hiding-rule", f"{user}: rule {rule!r} {what}", event,
            user=user, rule=rule, words=words)  # fmt: skip
    if ("name" in settings or "rulename" in settings) and not rule.strip(" .,;_-"):
        add("medium", "disguised-rule", f"{user}: rule with a near-empty name {rule!r}", event,
            user=user, rule=rule)  # fmt: skip


def body(args, logger):
    events = list(audit_events(load_records(args.path, args.max_bytes), args.path))
    if not events:
        raise InputError(f"{args.path} has no audit events with an Operation")
    logger.info("%d audit events", len(events))
    internal = {d.lower() for d in args.internal_domain}
    findings = []

    def add(severity, category, summary, event, **details):
        findings.append(
            finding(
                TOOL,
                severity,
                category,
                summary,
                source=args.path,
                timestamp=parse_time(str(event.get("CreationTime", ""))),
                details={
                    **details,
                    "operation": event.get("Operation"),
                    "client_ip": event.get("ClientIP", ""),
                },
            )  # fmt: skip
        )

    for event in events:
        operation = str(event["Operation"]).strip().rstrip(".").lower()
        user = str(event.get("UserId", "?"))
        target = str(event.get("ObjectId", "?"))
        if operation in RULE_OPERATIONS:
            check_rule(event, internal, add)
        elif operation in ("consent to application", "add delegated permission grant",
                           "add app role assignment to service principal"):  # fmt: skip
            risky = sorted(set(RISKY_SCOPES.findall(str(event.get("ModifiedProperties", "")))))
            add("high" if risky else "medium", "app-consent",
                f"{user} granted access to an application ({target})"
                + (f": {', '.join(risky)}" if risky else ""),
                event, user=user, scopes=risky)  # fmt: skip
        elif operation == "add-mailboxpermission":
            rights = parameters(event)
            if "fullaccess" in rights.get("accessrights", "").lower():
                add("medium", "mailbox-permission",
                    f"{user} gave {rights.get('user', '?')} full access to {rights.get('identity') or target}",
                    event, user=user)  # fmt: skip
    return findings


def main(argv=None):
    parser = build_tool_parser("Find malicious inbox rules and app consents.", TOOL)
    parser.add_argument("path", help="audit log export (CSV or JSON)")
    parser.add_argument(
        "--internal-domain", action="append", default=[],
        help="your mail domain (repeatable; default: the rule owner's)",
    )  # fmt: skip
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
