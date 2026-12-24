#!/usr/bin/env python3
"""
List persistence points on a host or mounted image and flag the suspicious ones.

Usage:
    sudo python Tools/PersistenceHunter/persistencehunter.py
    python Tools/PersistenceHunter/persistencehunter.py --root /mnt/image
    python Tools/PersistenceHunter/persistencehunter.py --reg run.reg --task-xml updater.xml

Requirements:
    secscripts (pip install -e .). Root privileges to see everything on a live host.

Read-only. Covers cron, systemd units, launch agents and daemons, shell
profiles, rc.local and ld.so.preload; Windows run keys and scheduled tasks are
read from "reg export" and "schtasks /query /xml" output.
"""

import plistlib
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts.findings import finding  # noqa: E402
from secscripts.indicators import ENCODED_POWERSHELL, PIPE_TO_SHELL  # noqa: E402
from secscripts.rootfs import matches  # noqa: E402
from secscripts.safeio import InputError, parse_xml, read_bytes, read_text  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "persistencehunter"
SUSPICIOUS = re.compile(
    r"/tmp/|/dev/shm/|/var/tmp/|/dev/tcp/"
    rf"|{PIPE_TO_SHELL}|{ENCODED_POWERSHELL}"
    r"|\bbase64\s+(?:-d\b|--decode)|\bnc(?:at)?\b[^\n]{0,80}\s-e\s|\bpython[\d.]*\s+-c\s"
    r"|\\temp\\|\\users\\public\\|\\appdata\\|\s-e(?:nc|ncodedcommand)\s"
    r"|\bmshta\b|\brundll32\b[^\n]{0,80}javascript|\bregsvr32\b[^\n]{0,80}/i:http",
    re.IGNORECASE,
)
_HOMES = ("home/*", "root", "Users/*")
_PROFILES = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile",
             ".zshenv")  # fmt: skip
CRON = (
    "etc/crontab",
    "etc/cron.d/*",
    "etc/cron.hourly/*",
    "etc/cron.daily/*",
    "etc/cron.weekly/*",
    "etc/cron.monthly/*",
    "var/spool/cron/*",
    "var/spool/cron/crontabs/*",
    "usr/lib/cron/tabs/*",
    "private/etc/crontab",
)
SYSTEMD = (
    "etc/systemd/system/*.service",
    "etc/systemd/system/*/*.service",
    "etc/systemd/user/*.service",
    *(f"{home}/.config/systemd/user/*.service" for home in _HOMES),
)
LAUNCHD = (
    "Library/LaunchAgents/*.plist",
    "Library/LaunchDaemons/*.plist",
    *(f"{home}/Library/LaunchAgents/*.plist" for home in _HOMES),
)
SHELL = (
    "etc/profile",
    "etc/profile.d/*",
    "etc/bash.bashrc",
    "etc/bashrc",
    "etc/zshrc",
    "etc/zshenv",
    "etc/rc.local",
    *(f"{home}/{name}" for home in _HOMES for name in _PROFILES),
)
PRELOAD = ("etc/ld.so.preload",)
RUN_KEY = re.compile(r"\\(?:Run|RunOnce|RunServices|RunOnceEx)$|\\Winlogon$", re.IGNORECASE)
WINLOGON_VALUES = {"shell": "explorer.exe", "userinit": "c:\\windows\\system32\\userinit.exe,"}


class Collector:
    def __init__(self):
        self.findings = []

    def add(self, severity, category, summary, source, **details):
        self.findings.append(
            finding(TOOL, severity, category, summary[:500], source=source, details=details)
        )

    def command(self, kind, command, source):
        """Record one autostart command, raising it if it looks hostile."""
        match = SUSPICIOUS.search(command)
        if match:
            self.add(
                "high",
                "suspicious-persistence",
                f"{kind} runs a suspicious command ({match[0].strip()[:60]})",
                source,
                kind=kind,
                command=command[:1000],
            )
        else:
            self.add("info", kind, command, source, command=command[:1000])


def _lines(text):
    return (s for line in text.splitlines() if (s := line.strip()) and not s.startswith("#"))


def scan_root(root: Path, out: Collector, max_bytes, logger):
    """Check every known location under ``root``."""
    groups = (
        ("cron", CRON),
        ("systemd", SYSTEMD),
        ("launchd", LAUNCHD),
        ("shell-profile", SHELL),
        ("ld-preload", PRELOAD),
    )
    seen = 0
    for kind, patterns in groups:
        for name, real in matches(root, patterns):
            seen += 1
            if real is None:
                out.add("info", "broken-link", "link target is not inside the root", name)
                continue
            try:
                data = read_bytes(real, max_bytes)
            except InputError as exc:
                logger.warning("%s", exc)
                continue
            if kind == "launchd":
                _launchd(data, name, out)
                continue
            text = data.decode("utf-8", errors="replace")
            if kind == "ld-preload":
                for line in _lines(text):
                    out.add("high", "ld-preload", f"library preloaded everywhere: {line}", name)
            elif kind == "shell-profile":
                # Profiles are long and ordinary, so only report suspicious lines.
                for line in _lines(text):
                    if SUSPICIOUS.search(line):
                        out.command(kind, line, name)
            elif kind == "systemd":
                for line in _lines(text):
                    key, _, value = line.partition("=")
                    if key.strip().startswith("Exec") and value.strip():
                        out.command(kind, value.strip(), name)
            else:
                for line in _lines(text):
                    if not re.match(r"[A-Za-z_]+\s*=", line):  # not a variable
                        out.command(kind, line, name)
    return seen


def _launchd(data, name, out):
    try:
        plist = plistlib.loads(data)
        arguments = plist.get("ProgramArguments") or [plist.get("Program")]
        command = " ".join(str(a) for a in arguments if a)
    except Exception:  # plistlib raises many types on damaged files
        out.add("medium", "unreadable-plist", "launch item could not be parsed", name)
        return
    if command:
        out.command("launchd", command, name)


def _reg_value(raw):
    if raw.startswith('"'):
        return re.sub(r"\\(.)", r"\1", raw[1:-1] if raw.endswith('"') else raw[1:])
    if raw.lower().startswith(("hex(2):", "hex(1):", "hex(7):")):
        digits = re.sub(r"[^0-9a-fA-F]", "", raw.split(":", 1)[1])
        data = bytes.fromhex(digits[: len(digits) // 2 * 2])
        return data.decode("utf-16-le", errors="replace").rstrip("\0")
    return raw


def scan_reg(path, out: Collector, max_bytes):
    """Autostart values from a ``reg export`` file."""
    text = read_text(path, max_bytes)
    if not text.lstrip().startswith(("Windows Registry Editor", "REGEDIT")):
        raise InputError(f"{path} is not a registry export")
    text = re.sub(r"\\\r?\n\s*", "", text)  # join continued hex lines
    key = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            key = line.strip("[]")
            continue
        match = re.match(r'(?:"((?:[^"\\]|\\.)*)"|@)=(.*)', line)
        if not match or not RUN_KEY.search(key):
            continue
        name, value = match[1] or "(default)", _reg_value(match[2])
        source = f"{path}:{key}\\{name}"
        if key.lower().endswith("winlogon"):
            usual = WINLOGON_VALUES.get(name.lower())
            if usual is None:
                continue
            if value.lower() != usual:
                out.add(
                    "high",
                    "suspicious-persistence",
                    f"Winlogon {name} has been changed to {value}",
                    source,
                    kind="winlogon",
                    command=value,
                )
            continue
        out.command("run-key", value, source)


def scan_task(path, out: Collector, max_bytes):
    """Commands from a scheduled task XML export."""
    root = parse_xml(read_bytes(path, max_bytes), str(path))
    if root.tag.rsplit("}", 1)[-1] not in ("Task", "Tasks"):
        raise InputError(f"{path} is not a scheduled task export")
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1] != "Exec":
            continue
        parts = {child.tag.rsplit("}", 1)[-1]: child.text or "" for child in node}
        command = f"{parts.get('Command', '')} {parts.get('Arguments', '')}".strip()
        if command:
            out.command("scheduled-task", command, str(path))


def body(args, logger):
    out = Collector()
    root = args.root
    if root is None and not (args.reg or args.task_xml):
        root = "/"
    if root is not None:
        if not Path(root).is_dir():
            raise InputError(f"no such directory: {root}")
        if not scan_root(Path(root), out, args.max_bytes, logger):
            raise InputError(f"nothing to examine under {root}: no known persistence locations")
    for path in args.reg:
        scan_reg(path, out, args.max_bytes)
    for path in args.task_xml:
        scan_task(path, out, args.max_bytes)
    logger.info("%d record(s)", len(out.findings))
    return out.findings


def main(argv=None):
    parser = build_tool_parser("Find persistence on a host, image or export.", TOOL)
    parser.add_argument("--root", help="mounted image or / (default when no export is given)")
    parser.add_argument("--reg", action="append", default=[], help="reg export file (repeatable)")
    parser.add_argument(
        "--task-xml", action="append", default=[], help="scheduled task XML (repeatable)"
    )
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
