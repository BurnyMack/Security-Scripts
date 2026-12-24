#!/usr/bin/env python3
"""
Report public exposure and weak credentials from exported AWS CLI output.

Usage:
    python Tools/AWSExposureCheck/awsexposurecheck.py exports/
    python Tools/AWSExposureCheck/awsexposurecheck.py exports/ --key-age 60

Requirements:
    secscripts (pip install -e .). See the README for the export commands.

Works on files only: no AWS credentials are used and nothing is changed.
"""

import base64
import binascii
import csv
import io
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts.findings import finding, parse_time  # noqa: E402
from secscripts.safeio import InputError, decode_text, parse_json, read_text  # noqa: E402
from secscripts.tool import build_tool_parser, positive_int, run  # noqa: E402

TOOL = "awsexposurecheck"
KINDS = {
    "security-groups": "aws ec2 describe-security-groups",
    "buckets": "aws s3api get-bucket-acl / get-bucket-policy / get-bucket-policy-status",
    "credential-report": "aws iam get-credential-report",
    "access-keys": "aws iam list-access-keys",
}
SENSITIVE_PORTS = {22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
                   3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch",
                   27017: "MongoDB"}  # fmt: skip
WEB_PORTS = {80, 443}
ANYWHERE = ("0.0.0.0/0", "::/0")
PUBLIC_GROUPS = ("/global/AllUsers", "/global/AuthenticatedUsers")


class Check:
    def __init__(self, as_of, key_age):
        self.as_of = as_of
        self.limit = timedelta(days=key_age)
        self.findings = []
        self.seen = set()

    def add(self, severity, category, summary, source, **details):
        self.findings.append(
            finding(TOOL, severity, category, summary, source=source, details=details)
        )

    def security_groups(self, groups, source):
        self.seen.add("security-groups")
        for group in groups:
            label = f"{group.get('GroupName', '?')} ({group.get('GroupId', '?')})"
            for rule in group.get("IpPermissions", []):
                ranges = [r.get("CidrIp") for r in rule.get("IpRanges", [])]
                ranges += [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])]
                if not set(ranges) & set(ANYWHERE):
                    continue
                low, high = rule.get("FromPort"), rule.get("ToPort")
                if rule.get("IpProtocol") == "-1" or low is None:
                    self.add("high", "open-security-group",
                             f"{label} allows all traffic from anywhere", source)  # fmt: skip
                    continue
                if rule.get("IpProtocol") in ("icmp", "icmpv6"):
                    continue
                exposed = [n for p, n in SENSITIVE_PORTS.items() if low <= p <= high]
                ports = str(low) if low == high else f"{low}-{high}"
                if exposed:
                    self.add("high", "open-security-group",
                             f"{label} exposes {', '.join(exposed)} to the internet", source,
                             ports=ports)  # fmt: skip
                elif not (low == high and low in WEB_PORTS):
                    self.add("medium", "open-security-group",
                             f"{label} opens port(s) {ports} to the internet", source,
                             ports=ports)  # fmt: skip

    def bucket(self, document, source):
        self.seen.add("buckets")
        for grant in document.get("Grants", []):
            uri = grant.get("Grantee", {}).get("URI", "")
            if uri.endswith(PUBLIC_GROUPS):
                self.add("high", "public-bucket",
                         f"ACL grants {grant.get('Permission')} to {uri.rsplit('/', 1)[-1]}",
                         source)  # fmt: skip
        if document.get("PolicyStatus", {}).get("IsPublic") is True:
            self.add("high", "public-bucket", "bucket policy status is public", source)
        if "Policy" in document:
            policy = parse_json(document["Policy"], source)
            statements = policy.get("Statement", [])
            for statement in [statements] if isinstance(statements, dict) else statements:
                principal = statement.get("Principal")
                if isinstance(principal, dict):
                    principal = principal.get("AWS")
                anyone = principal == "*" or (isinstance(principal, list) and "*" in principal)
                if anyone and statement.get("Effect") == "Allow":
                    conditional = bool(statement.get("Condition"))
                    self.add(
                        "low" if conditional else "high",
                        "public-bucket",
                        f"policy allows anyone to {statement.get('Action')}"
                        + (" subject to a condition" if conditional else ""),
                        source,
                    )

    def _stale(self, stamp):
        when = parse_time(stamp)
        return when is not None and self.as_of - when > self.limit

    def credential_report(self, text, source):
        rows = list(csv.DictReader(io.StringIO(text)))
        if not rows or "mfa_active" not in rows[0]:
            raise InputError(f"{source} is not an IAM credential report")
        self.seen.add("credential-report")
        for row in rows:
            user = row.get("user", "?")
            root = user == "<root_account>"
            keys = [n for n in ("1", "2") if row.get(f"access_key_{n}_active") == "true"]
            if row.get("mfa_active") == "false" and (root or row.get("password_enabled") == "true"):
                self.add("high", "no-mfa", f"{user} can sign in without MFA", source, user=user)
            if root and keys:
                self.add("high", "root-access-key", "the root user has an active access key",
                         source)  # fmt: skip
            for number in keys:
                rotated = row.get(f"access_key_{number}_last_rotated", "")
                if self._stale(rotated):
                    self.add("medium", "old-access-key",
                             f"{user} has an active key last rotated {rotated[:10]}", source,
                             user=user)  # fmt: skip

    def access_keys(self, keys, source):
        self.seen.add("access-keys")
        for key in keys:
            created = str(key.get("CreateDate", ""))
            if key.get("Status") == "Active" and self._stale(created):
                user = key.get("UserName", "?")
                self.add("medium", "old-access-key",
                         f"{user} has an active key created {created[:10]}", source,
                         user=user, key_id=key.get("AccessKeyId", ""))  # fmt: skip

    def file(self, path, max_bytes):
        """Check one export, recognised by its content rather than its name."""
        source = str(path)
        text = read_text(path, max_bytes)
        if path.suffix.lower() == ".csv":
            self.credential_report(text, source)
            return
        document = parse_json(text, source)
        if not isinstance(document, dict):
            raise InputError(f"{source} is not AWS CLI output")
        if "SecurityGroups" in document:
            self.security_groups(document["SecurityGroups"], source)
        elif {"Grants", "Policy", "PolicyStatus"} & set(document):
            self.bucket(document, source)
        elif "AccessKeyMetadata" in document:
            self.access_keys(document["AccessKeyMetadata"], source)
        elif "Content" in document:
            try:
                content = base64.b64decode(document["Content"], validate=True)
            except (binascii.Error, ValueError) as exc:
                raise InputError(f"{source}: bad credential report encoding") from exc
            self.credential_report(decode_text(content, source), source)
        else:
            self.add("info", "unrecognised-export", f"not a supported export: {path.name}", source)


def body(args, logger):
    directory = Path(args.directory)
    if not directory.is_dir():
        raise InputError(f"no such directory: {directory}")
    as_of = parse_time(args.as_of) if args.as_of else datetime.now(UTC)
    if as_of is None:
        raise InputError(f"--as-of is not an ISO-8601 time: {args.as_of}")
    check = Check(as_of, args.key_age)
    files = sorted(
        p for p in directory.iterdir()
        if p.suffix.lower() in (".json", ".csv") and p.is_file() and not p.is_symlink()
    )  # fmt: skip
    for path in files:
        check.file(path, args.max_bytes)
    if not check.seen:
        raise InputError(f"no supported AWS exports in {directory}")
    for kind, command in KINDS.items():
        if kind not in check.seen:
            check.add("info", "not-checked", f"no {kind} export (from: {command})", str(directory))
    logger.info("%d file(s) read", len(files))
    return check.findings


def main(argv=None):
    parser = build_tool_parser("Check AWS exports for public exposure.", TOOL)
    parser.add_argument("directory", help="folder of AWS CLI JSON / CSV exports")
    parser.add_argument(
        "--key-age", type=positive_int, default=90,
        help="report active access keys older than this many days (default: 90)",
    )  # fmt: skip
    parser.add_argument("--as-of", help="measure key age from this time (default: now)")
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
