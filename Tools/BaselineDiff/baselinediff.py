#!/usr/bin/env python3
"""
Snapshot users, services, ports and key files, then report what changed.

Usage:
    sudo python Tools/BaselineDiff/baselinediff.py snapshot -o baseline.json
    sudo python Tools/BaselineDiff/baselinediff.py diff baseline.json
    python Tools/BaselineDiff/baselinediff.py diff baseline.json later.json
    python Tools/BaselineDiff/baselinediff.py snapshot --root /mnt/image -o image.json

Requirements:
    secscripts (pip install -e .). Linux or macOS.

Nothing on the host is changed. The only file written is the snapshot named by
-o. With --root, listening ports cannot be read and are not compared.
"""

import json
import logging
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts.findings import finding  # noqa: E402
from secscripts.hashing import sha256_file  # noqa: E402
from secscripts.rootfs import matches  # noqa: E402
from secscripts.safeio import InputError, load_json  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "baselinediff"
VERSION = 1
SECTIONS = ("users", "services", "ports", "files")
KEY_FILES = (
    "etc/passwd",
    "etc/shadow",
    "etc/group",
    "etc/sudoers",
    "etc/sudoers.d/*",
    "etc/ssh/sshd_config",
    "etc/ssh/sshd_config.d/*",
    "etc/hosts",
    "etc/crontab",
    "etc/ld.so.preload",
    "root/.ssh/authorized_keys",
    "home/*/.ssh/authorized_keys",
    "Users/*/.ssh/authorized_keys",
)
SERVICE_FILES = (
    "etc/systemd/system/*.wants/*.service",
    "Library/LaunchDaemons/*.plist",
    "Library/LaunchAgents/*.plist",
)
SERVICE_DIRS = ("etc/systemd/system", "Library/LaunchDaemons")
# Fixed, read-only commands run from system directories only, never via a shell.
COMMAND_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")


def run_command(*argv):
    """Output of a read-only system command, or None if it is unavailable."""
    for directory in COMMAND_DIRS:
        program = Path(directory) / argv[0]
        if not program.is_file():
            continue
        try:
            done = subprocess.run(
                [str(program), *argv[1:]], capture_output=True, timeout=60, check=True
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout.decode("utf-8", errors="replace")
    return None


def parse_passwd(text):
    users = {}
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) == 7 and not line.startswith(("#", "+", "-")):
            users[fields[0]] = {
                "uid": fields[2],
                "gid": fields[3],
                "home": fields[5],
                "shell": fields[6],
            }
    return users


def parse_dscl(text):
    """``dscl . -list /Users UniqueID`` output (macOS)."""
    users = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            users[parts[0]] = {"uid": parts[1]}
    return users


def parse_systemctl(text):
    return sorted({line.split()[0] for line in text.splitlines() if ".service" in line})


def parse_launchctl(text):
    names = (line.split("\t")[-1] for line in text.splitlines()[1:])
    # Per-launch "application.*" labels change constantly and are not services.
    return sorted({n for n in names if n and not n.startswith("application.")})


def parse_ss(text):
    """``ss -H -lntu``: protocol and local address of each listener."""
    ports = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 5:
            ports.add(f"{fields[0]} {fields[4]}")
    return sorted(ports)


def parse_netstat(text):
    """``netstat -an -p tcp`` (macOS): listening sockets."""
    return sorted(
        {
            f"{f[0]} {f[3]}"
            for f in (line.split() for line in text.splitlines())
            if len(f) >= 6 and f[-1] == "LISTEN"
        }
    )


def _from_command(logger, parser, *argv):
    """Parsed command output, or None if the section could not be collected.

    A running system always has services and listeners, so an empty result means
    the command was blocked or failed. Recording it as empty would later report
    everything as newly added.
    """
    output = run_command(*argv)
    parsed = None if output is None else parser(output)
    if not parsed:
        logger.warning("nothing from %r; that section will not be compared", argv[0])
        return None
    return parsed


def collect_files(root, extra, logger):
    hashes = {}
    for name, real in matches(root, [*KEY_FILES, *extra]):
        if real is None:
            hashes[name] = "missing-target"
            continue
        try:
            hashes[name] = sha256_file(real)
        except OSError as exc:
            logger.warning("could not hash %s: %s", name, exc.strerror)
            hashes[name] = "unreadable"
    return hashes


def snapshot(root, extra=(), logger=None):
    """Collect a snapshot of the live host (``root`` None) or a mounted image."""
    logger = logger or logging.getLogger(TOOL)
    live = root is None
    base = Path("/" if live else root)
    if not base.is_dir():
        raise InputError(f"no such directory: {base}")
    passwd = [real for _, real in matches(base, ["etc/passwd"]) if real]
    users = parse_passwd(passwd[0].read_text(errors="replace")) if passwd else {}
    services = sorted(name for name, _ in matches(base, SERVICE_FILES))
    if not services and not any((base / d).is_dir() for d in SERVICE_DIRS):
        services = None  # nowhere to look, as opposed to nothing enabled
    ports = None
    if live and platform.system() == "Darwin":
        users = (
            _from_command(logger, parse_dscl, "dscl", ".", "-list", "/Users", "UniqueID") or users
        )
        services = _from_command(logger, parse_launchctl, "launchctl", "list")
        ports = _from_command(logger, parse_netstat, "netstat", "-an", "-p", "tcp")
    elif live:
        services = _from_command(
            logger, parse_systemctl, "systemctl", "list-unit-files", "--type=service",
            "--state=enabled", "--no-legend", "--plain",
        )  # fmt: skip
        ports = _from_command(logger, parse_ss, "ss", "-H", "-lntu")
    files = collect_files(base, [e.lstrip("/") for e in extra], logger)
    if not (users or files):
        raise InputError(f"nothing to snapshot under {base}: no passwd or key files")
    return {
        "version": VERSION,
        "users": users or None,
        "services": services,
        "ports": ports,
        "files": files,
    }


def write_snapshot(target, data, force):
    """Create the snapshot, never writing through an existing file or link."""
    if not force:
        try:
            with open(target, "x", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
        except FileExistsError:
            raise InputError(f"{target} exists (use --force to replace it)") from None
        return
    # Replacing the name, not opening it, so a planted link is not followed.
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def load_snapshot(path, max_bytes):
    data = load_json(path, max_bytes)
    shapes = {"users": dict, "services": list, "ports": list, "files": dict}
    if (
        not isinstance(data, dict)
        or data.get("version") != VERSION
        or any(not isinstance(data.get(k), (t, type(None))) for k, t in shapes.items())
    ):
        raise InputError(f"{path} is not a baselinediff snapshot")
    return data


def compare(before, after, source):
    findings = []

    def add(severity, category, summary, **details):
        findings.append(finding(TOOL, severity, category, summary, source=source, details=details))

    for section in SECTIONS:
        old, new = before.get(section), after.get(section)
        if old is None or new is None:
            add("info", "not-compared", f"{section} is missing from one snapshot")
            continue
        added = sorted(set(new) - set(old))
        removed = sorted(set(old) - set(new))
        changed = sorted(
            k for k in set(old) & set(new) if isinstance(old, dict) and old[k] != new[k]
        )
        for name in added:
            if section == "users":
                add("high", "user-added", f"new user {name}", after=new[name])
            elif section == "services":
                add("medium", "service-added", f"new service {name}")
            elif section == "ports":
                add("medium", "port-opened", f"now listening on {name}")
            else:
                add("medium", "file-added", f"new key file {name}", after=new[name])
        for name in removed:
            category = {"users": "user-removed", "services": "service-removed",
                        "ports": "port-closed", "files": "file-removed"}[section]  # fmt: skip
            severity = "info" if section == "ports" else "low"
            add(severity, category, f"no longer present: {name}")
        for name in changed:
            if section == "users":
                uid = new[name].get("uid") if isinstance(new[name], dict) else None
                add(
                    "high" if uid == "0" else "medium",
                    "user-changed",
                    f"user {name} has changed",
                    before=old[name],
                    after=new[name],
                )
            else:
                add("medium", "file-changed", f"{name} has changed", before=old[name],
                    after=new[name])  # fmt: skip
    return findings


def body(args, logger):
    if args.action == "snapshot":
        if args.baseline or not args.output:
            raise InputError("snapshot takes -o FILE and no other files")
        data = snapshot(args.root, args.file, logger)
        write_snapshot(Path(args.output), data, args.force)
        return [
            finding(
                TOOL,
                "info",
                "snapshot",
                f"{section}: {len(data[section] or [])} entries",
                source=args.output,
            )  # fmt: skip
            for section in SECTIONS
        ]
    if not args.baseline:
        raise InputError("diff needs a baseline snapshot")
    before = load_snapshot(args.baseline, args.max_bytes)
    if args.current:
        after = load_snapshot(args.current, args.max_bytes)
    else:
        after = snapshot(args.root, args.file, logger)
    return compare(before, after, args.current or args.root or "this host")


def main(argv=None):
    parser = build_tool_parser("Compare a host against an earlier snapshot.", TOOL)
    parser.add_argument("action", choices=("snapshot", "diff"))
    parser.add_argument("baseline", nargs="?", help="diff: the earlier snapshot")
    parser.add_argument("current", nargs="?", help="diff: later snapshot (default: collect now)")
    parser.add_argument("-o", "--output", help="snapshot: file to write")
    parser.add_argument("--force", action="store_true", help="replace an existing snapshot")
    parser.add_argument("--root", help="examine a mounted image instead of this host")
    parser.add_argument(
        "--file", action="append", default=[], help="extra file or glob to hash (repeatable)"
    )
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
