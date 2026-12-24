"""Find, defang and refang indicators of compromise in text."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

# PowerShell accepts any prefix of -EncodedCommand.
ENCODED_POWERSHELL = (
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,200}?\s[-/]e(?:c|n[codema]{0,12})?"
    r"\s+[A-Za-z0-9+/=]{4,}"
)
# A download piped into a shell, however the shell is spelled.
PIPE_TO_SHELL = (
    r"\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+(?:-\S+\s+){0,5})?"
    r"(?:(?:/usr)?(?:/local)?/bin/)?(?:env\s+)?"
    # Interpreters only count when they run the download itself, not -m or -c.
    r"(?:(?:ba|z|da)?sh\b|(?:python[\d.]*|perl|ruby)\b(?!\s+-[a-zA-Z]))"
)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\x00-\x1f]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,24}\b")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_HASH = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Za-z])"
)
_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,20}[A-Za-z]{2,24}(?![\w-])"
)
# Look like domains in prose but are almost always file names or code.
_FILE_SUFFIXES = frozenset(
    "bat bin bmp cfg conf css csv dat db dll doc docm docx eml exe gif htm html ico ini iso jar "
    "jpeg jpg js json lnk log md msi pdf php png ppt pptx ps1 py rar sh sys tmp txt vbs xls "
    "xlsm xlsx xml yaml yml".split()
)
_INTERNAL_SUFFIXES = (".local", ".localdomain", ".localhost", ".internal", ".lan", ".arpa")
_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}


def refang(text: str) -> str:
    """Undo common defanging: ``hxxp``, ``[.]``, ``[at]`` and friends."""
    text = re.sub(r"\bhxxp(s?)(?=\[?:)", r"http\1", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", text, flags=re.IGNORECASE)
    text = re.sub(r"\[@\]|\[at\]|\(@\)|\{@\}|\(at\)", "@", text, flags=re.IGNORECASE)
    return text.replace("[://]", "://").replace("[:]", ":")


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 to 8)."""
    if not data:
        return 0.0
    size = len(data)
    return -sum(n / size * math.log2(n / size) for n in Counter(data).values())


def defang(value: str) -> str:
    """Make an indicator safe to paste: it will not be turned into a link."""
    value = re.sub(r"^http(s?)://", r"hxxp\1://", value, flags=re.IGNORECASE)
    value = re.sub(r"^ftp://", "fxp://", value, flags=re.IGNORECASE)
    return value.replace(".", "[.]").replace("@", "[@]")


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def is_public_host(host: str) -> bool:
    """True unless the host is a private address or an internal-only name."""
    host = host.strip("[]").rstrip(".").lower()
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return "." in host and not host.endswith(_INTERNAL_SUFFIXES)


def url_host(url: str) -> str:
    """The lower-cased host of a URL, or "" if it cannot be parsed."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def extract(text: str) -> Counter:
    """Count every indicator in ``text`` as ``(kind, value)`` pairs."""
    text = refang(text)
    found: Counter = Counter()
    for match in _URL.finditer(text):
        url = match[0].rstrip(".,;:!?)]}")
        found["url", url] += 1
        host = url_host(url)
        if host and _DOMAIN.fullmatch(host):
            found["domain", host] += 1
    for match in _EMAIL.finditer(text):
        address = match[0].lower()
        found["email", address] += 1
        found["domain", address.rsplit("@", 1)[1]] += 1
    for kind, regex in (("ipv4", _IPV4), ("ipv6", _IPV6)):
        for match in regex.finditer(text):
            try:
                address = ipaddress.ip_address(match[0])
            except ValueError:
                continue
            found[kind, str(address)] += 1
    for match in _HASH.finditer(text):
        found[_HASH_KIND[len(match[0])], match[0].lower()] += 1
    # Bare domains, with URLs and addresses blanked so they are not counted twice.
    for match in _DOMAIN.finditer(_EMAIL.sub(" ", _URL.sub(" ", text))):
        domain = match[0].lower()
        if domain.rsplit(".", 1)[1] not in _FILE_SUFFIXES:
            found["domain", domain] += 1
    return found
