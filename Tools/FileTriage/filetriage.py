#!/usr/bin/env python3
"""
Triage suspicious files: hashes, real type, entropy and telling strings.

Usage:
    python Tools/FileTriage/filetriage.py sample.bin
    python Tools/FileTriage/filetriage.py downloads/ --output-format csv

Requirements:
    secscripts (pip install -e .).

The file is only read, never executed. Directories are searched recursively
without following symlinks.
"""

import hashlib
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import indicators  # noqa: E402
from secscripts.findings import finding  # noqa: E402
from secscripts.safeio import InputError, read_bytes  # noqa: E402
from secscripts.tool import build_tool_parser, positive_int, run  # noqa: E402

TOOL = "filetriage"
MIN_ENTROPY_SIZE = 1024
MAGIC = (
    (b"MZ", "windows-executable"),
    (b"\x7fELF", "elf-executable"),
    (b"\xcf\xfa\xed\xfe", "macho-executable"),
    (b"\xca\xfe\xba\xbe", "macho-or-java"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
    (b"\x1f\x8b", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"#!", "script"),
)
EXECUTABLE = {"windows-executable", "elf-executable", "macho-executable", "script"}
# Already compressed, so high entropy says nothing about them.
COMPRESSED = {"zip", "png", "jpeg", "gif", "gzip", "7z", "rar"}
EXTENSIONS = {
    "windows-executable": "exe dll sys scr cpl com ocx efi",
    "zip": "zip docx xlsx pptx docm xlsm pptm jar apk odt ods odp nupkg whl",
    "ole": "doc xls ppt msi msg",
    "pdf": "pdf",
    "png": "png",
    "jpeg": "jpg jpeg",
    "gif": "gif",
    "gzip": "gz tgz",
    "7z": "7z",
    "rar": "rar",
}
EXPECTED = {ext: kind for kind, names in EXTENSIONS.items() for ext in names.split()}
RULES = (
    ("encoded PowerShell", rb"powershell[^\r\n]{0,200}?\s-e(?:nc|ncodedcommand)?\s"),
    ("download cradle", rb"DownloadString\s*\(|DownloadFile\s*\(|Invoke-Expression|\bIEX\s*\("),
    ("process injection API", rb"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread"),
    ("reverse shell", rb"/dev/tcp/|\bnc(?:at)?\s+-e\s|bash\s+-i\s+>&"),
    ("persistence", rb"CurrentVersion\\Run|schtasks(?:\.exe)?\s+/create"),
    ("shadow copy deletion", rb"vssadmin(?:\.exe)?\s+delete\s+shadows"),
)


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 to 8)."""
    if not data:
        return 0.0
    size = len(data)
    return -sum(n / size * math.log2(n / size) for n in Counter(data).values())


def detect_type(data: bytes) -> str:
    for magic, kind in MAGIC:
        if data.startswith(magic):
            return kind
    return "unknown" if b"\x00" in data[:4096] else "text"


def iter_files(paths, limit):
    """Yield regular files, walking directories without following symlinks."""
    count = 0
    for name in paths:
        path = Path(name)
        if path.is_dir():
            found = (
                Path(root) / file
                for root, _, files in os.walk(path)
                for file in sorted(files)
                if not (Path(root) / file).is_symlink()
            )
        elif path.is_file():
            found = [path]
        else:
            raise InputError(f"no such file or directory: {path}")
        for file in found:
            if not file.is_file():
                continue
            count += 1
            if count > limit:
                raise InputError(f"more than {limit} files (see --max-files)")
            yield file


def triage(path: Path, data: bytes, threshold: float):
    """Return the findings for one file."""
    findings = []

    def add(severity, category, summary, **details):
        findings.append(
            finding(TOOL, severity, category, summary, source=str(path), details=details)
        )

    kind = detect_type(data)
    bits = round(entropy(data), 3)
    add(
        "info",
        "file",
        f"{kind}, {len(data)} bytes",
        type=kind,
        size=len(data),
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        entropy=bits,
    )

    suffixes = [s.lower().lstrip(".") for s in path.suffixes]
    extension = suffixes[-1] if suffixes else ""
    expected = EXPECTED.get(extension)
    if data and expected and expected != kind:
        severity = "high" if kind in EXECUTABLE else "medium"
        add(severity, "type-mismatch", f"named .{extension} but the content is {kind}")
    elif kind == "windows-executable" and not expected:
        add("high", "type-mismatch", f"executable hidden behind the name {path.name}")
    if len(suffixes) > 1 and suffixes[-2] in EXPECTED and kind in EXECUTABLE:
        add("medium", "double-extension", f"double extension: {path.name}")

    if len(data) >= MIN_ENTROPY_SIZE and kind not in COMPRESSED and bits > threshold:
        add("medium", "high-entropy", f"entropy {bits} suggests packed or encrypted content")

    # The NUL-stripped view catches UTF-16 strings.
    views = (data, data.replace(b"\x00", b"")) if b"\x00" in data else (data,)
    for label, pattern in RULES:
        if any(re.search(pattern, view, re.IGNORECASE) for view in views):
            add("medium", "suspicious-strings", f"contains {label} strings", rule=label)

    urls = set()
    for match in re.finditer(rb"https?://[\x21-\x7e]{4,300}", views[-1]):
        url = match[0].decode("ascii").rstrip("\"'<>.,;)")
        if indicators.is_public_host(indicators.url_host(url)):
            urls.add(indicators.defang(url))
        if len(urls) == 20:
            break
    for url in sorted(urls):
        add("info", "string-url", url, url=url)
    return findings


def body(args, logger):
    findings = []
    for path in iter_files(args.paths, args.max_files):
        findings.extend(triage(path, read_bytes(path, args.max_bytes), args.entropy))
    logger.info("%d record(s)", len(findings))
    return findings


def main(argv=None):
    parser = build_tool_parser("Triage suspicious files without running them.", TOOL)
    parser.add_argument("paths", nargs="+", help="files or directories to examine")
    parser.add_argument(
        "--entropy",
        type=float,
        default=7.2,
        help="report entropy above this many bits per byte (default: 7.2)",
    )
    parser.add_argument(
        "--max-files", type=positive_int, default=10_000, help="most files to read (default: 10000)"
    )
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
