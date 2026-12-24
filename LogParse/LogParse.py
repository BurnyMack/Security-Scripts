"""
Regex/dpkt-based parsers for Apache, IIS, syslog, CEF, pcap, and YARA-rule
input, one method per format, each returning a list of dicts.

Library module — import ``LogParse`` and either call a format method directly
(``LogParse(path).Apache()``), dispatch by name (``.parse("apache")``), or let
``.detect()`` identify the format first. The ``CLIParse`` entry point drives
all three. ``dpkt`` is imported lazily so the text-format parsers work even
where it is not installed.
"""

import re
import socket

# Line-oriented regexes shared by the parsers and by format auto-detection, so
# both agree on exactly what each format looks like (single source of truth).
PATTERNS = {
    # Common and combined formats; referrer and agent are present in the latter.
    "apache": r'^(?:[\w.-]+:\d+ )?(?P<ip>\S+) \S+ .*? \[(?P<timestamp>[^\]]*)\] "(?P<request>.*?)" '
    r"(?P<status>\d+) (?P<size>\d+|-)"
    r'(?: "(?P<referrer>[^"\\]*(?:\\.[^"\\]*)*)" "(?P<agent>[^"\\]*(?:\\.[^"\\]*)*)")?',
    "iis": r'^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) (\S+) (\S+) (\S+) (\d+) (\d+) "([^"]*)"',
    "syslog": r"^(\S+ +\d+ \d+:\d+:\d+) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?: (.*)",
    "cef": r"CEF:(\d+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|(\d+)\|(.+)",
}
# Newer syslog daemons write ISO-8601 timestamps and may omit the PID.
SYSLOG_ISO = r"^(\d{4}-\d{2}-\d{2}T\S+) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?: (.*)"
# W3C extended (the IIS default) declares its columns in this directive.
W3C_FIELDS = "#Fields:"
# YARA rules span multiple lines, so detection scans the whole file rather than
# matching line by line.
YARA_PATTERN = r"rule\s+(\w+)\s+{([\s\S]*?)}"
# Order matters only for stable reporting; detection resolves ambiguity itself.
TEXT_FORMATS = ("apache", "iis", "syslog", "cef", "yara")


class LogParse:
    def __init__(self, data, lines=None):
        """Parse the file at ``data``, or ``lines`` if they are already loaded."""
        self.data = data
        self.lines = lines

    def _lines(self):
        if self.lines is not None:
            yield from self.lines
            return
        with open(self.data, encoding="utf-8", errors="replace") as handle:
            yield from handle

    def Apache(self):
        log_regex = re.compile(PATTERNS["apache"])
        results = []
        for line in self._lines():
            match = log_regex.search(line)
            if match:
                record = {
                    "IP": match.group("ip"),
                    "timestamp": match.group("timestamp"),
                    "URL": match.group("request"),
                    "Status Code": match.group("status"),
                    "Bytes Sent": match.group("size"),
                }
                if match.group("agent") is not None:
                    record["Referrer"] = match.group("referrer")
                    record["User Agent"] = match.group("agent")
                results.append(record)

        return results

    def IIS(self):
        log_regex = re.compile(PATTERNS["iis"])
        results = []
        fields = None  # set by a W3C "#Fields:" directive
        for line in self._lines():
            if line.startswith(W3C_FIELDS):
                fields = line[len(W3C_FIELDS) :].split()
                continue
            if fields is not None:
                record = self._w3c_record(fields, line)
                if record:
                    results.append(record)
                continue
            match = log_regex.match(line)
            if match:
                results.append(
                    {
                        "Date": match.group(1),
                        "Time": match.group(2),
                        "Client IP": match.group(3),
                        "HTTP Method": match.group(4),
                        "URL": match.group(5),
                        "Status Code": match.group(6),
                        "Bytes Sent": match.group(7),
                        "User Agent": match.group(8),
                    }
                )

        return results

    @staticmethod
    def _w3c_record(fields, line):
        """One W3C extended log line as an IIS record, or None."""
        values = line.split()
        if line.startswith("#") or len(values) != len(fields):
            return None
        row = dict(zip(fields, values, strict=True))
        url = row.get("cs-uri-stem", "")
        if row.get("cs-uri-query", "-") != "-":
            url += "?" + row["cs-uri-query"]
        return {
            "Date": row.get("date", ""),
            "Time": row.get("time", ""),
            "Client IP": row.get("c-ip", ""),
            "HTTP Method": row.get("cs-method", ""),
            "URL": url,
            "Status Code": row.get("sc-status", ""),
            "Bytes Sent": row.get("sc-bytes", ""),
            # IIS writes spaces in the user agent as "+".
            "User Agent": row.get("cs(User-Agent)", "").replace("+", " "),
        }

    def Syslog(self):
        patterns = [re.compile(PATTERNS["syslog"]), re.compile(SYSLOG_ISO)]
        results = []
        for line in self._lines():
            match = patterns[0].match(line) or patterns[1].match(line)
            if match:
                results.append(
                    {
                        "Timestamp": match.group(1),
                        "Hostname": match.group(2),
                        "Process": match.group(3),
                        "PID": match.group(4) or "",
                        "Message": match.group(5),
                    }
                )

        return results

    def CEF(self):
        cef_regex = re.compile(PATTERNS["cef"])
        results = []
        with open(self.data) as log_file:
            for line in log_file:
                match = cef_regex.match(line)
                if match:
                    cef_version = match.group(1)
                    vendor = match.group(2)
                    product = match.group(3)
                    version = match.group(4)
                    signature_id = match.group(5)
                    name = match.group(6)
                    severity = match.group(7)
                    extension = match.group(8)
                    results.append(
                        {
                            "CEF Version": cef_version,
                            "Vendor": vendor,
                            "Product": product,
                            "Version": version,
                            "Signature ID": signature_id,
                            "Name": name,
                            "Severity": severity,
                            "Extension": extension,
                        }
                    )

        return results

    def PCAP(self):
        import dpkt  # imported lazily; the text parsers don't need it

        results = []
        with open(self.data, "rb") as f:
            pcap = dpkt.pcap.Reader(f)
            for _ts, buf in pcap:
                eth = dpkt.ethernet.Ethernet(buf)
                # Check if it's an IP packet
                if isinstance(eth.data, dpkt.ip.IP):
                    ip = eth.data
                    src_ip = socket.inet_ntoa(ip.src)
                    dst_ip = socket.inet_ntoa(ip.dst)
                    # Check if it's a TCP packet
                    if isinstance(ip.data, dpkt.tcp.TCP):
                        tcp = ip.data
                        src_port = tcp.sport
                        dst_port = tcp.dport
                        results.append(
                            {
                                "Source IP": src_ip,
                                "Destination IP": dst_ip,
                                "Source Port": src_port,
                                "Destination Port": dst_port,
                            }
                        )

        return results

    def YARA(self):
        yara_regex = re.compile(YARA_PATTERN)
        results = []
        with open(self.data) as log_file:
            yara_rule = log_file.read()
            matches = yara_regex.findall(yara_rule)
            for match in matches:
                rule_name = match[0]
                rule_body = match[1].strip()
                results.append(
                    {
                        "Rule Name": rule_name,
                        "Rule Body": rule_body,
                    }
                )

        return results

    # Dispatch by format name, so callers don't rely on method-name casing
    # (the old getattr(self, fmt.capitalize()) was broken for iis/cef/yara).
    _DISPATCH = {
        "apache": "Apache",
        "iis": "IIS",
        "syslog": "Syslog",
        "cef": "CEF",
        "pcap": "PCAP",
        "yara": "YARA",
    }

    def parse(self, log_format):
        """Parse ``self.data`` as ``log_format`` and return a list of dicts."""
        try:
            method_name = self._DISPATCH[log_format]
        except KeyError:
            raise ValueError(f"unknown log format: {log_format!r}") from None
        return getattr(self, method_name)()

    def detect(self, max_lines=200):
        """Return the detected format name, or raise ``ValueError``.

        Counts how many of the first ``max_lines`` lines match each
        line-oriented format, plus a whole-file check for YARA. Raises if
        nothing matches (undetectable) or if two formats tie for the most
        matches (ambiguous).
        """
        line_regexes = {fmt: re.compile(PATTERNS[fmt]) for fmt in PATTERNS}
        counts = dict.fromkeys(line_regexes, 0)
        syslog_iso = re.compile(SYSLOG_ISO)
        head = ""
        w3c = False
        for index, line in enumerate(self._lines()):
            if index >= max_lines:
                break
            head += line
            w3c = w3c or line.startswith(W3C_FIELDS)
            for fmt, regex in line_regexes.items():
                if regex.search(line):
                    counts[fmt] += 1
            if syslog_iso.match(line):
                counts["syslog"] += 1
        if w3c:
            return "iis"
        yara_hits = len(re.findall(YARA_PATTERN, head))
        if yara_hits:
            counts["yara"] = yara_hits

        best = max(counts.values())
        if best == 0:
            raise ValueError("could not auto-detect log format")
        winners = sorted(fmt for fmt, count in counts.items() if count == best)
        if len(winners) > 1:
            raise ValueError("ambiguous log format; candidates: " + ", ".join(winners))
        return winners[0]
