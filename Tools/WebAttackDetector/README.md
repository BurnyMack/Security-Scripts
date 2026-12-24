# WebAttackDetector

Finds SQL injection, path traversal, Log4Shell lookups, scanner user agents and
webshell requests in
Apache (common or combined) and IIS W3C logs, using the `LogParse` parsers.

```
pip install -e .
python Tools/WebAttackDetector/webattackdetector.py access.log --output-format json
```

Hits are grouped by client, attack and whether the server answered 2xx: a
successful one is `high`. Matching is signature-based, so it will miss novel or
heavily obfuscated payloads, and POST bodies are not in access logs. Lines over
1 MiB are not examined and are reported as `oversized-line`; a warning counts
every line that could not be read. Try it:

```
python Tools/WebAttackDetector/make_sample.py /tmp/web && python Tools/WebAttackDetector/webattackdetector.py /tmp/web/access.log
```
