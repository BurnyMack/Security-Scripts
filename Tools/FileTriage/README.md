# FileTriage

First look at a suspicious file without running it: MD5/SHA-1/SHA-256, real type
from its magic bytes against its extension, entropy, and strings linked to
encoded PowerShell, download cradles, process injection, reverse shells,
persistence and shadow-copy deletion.

```
pip install -e .
python Tools/FileTriage/filetriage.py downloads/ --output-format csv
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--entropy` | 7.2 | report entropy above this (compressed formats are skipped) |
| `--max-files` | 10000 | most files to read from directories |
| `--max-bytes` | 256 MiB | largest file to read |

A string match is a lead to follow, not proof that a file is malicious. Try it:

```
python Tools/FileTriage/make_sample.py /tmp/ft && python Tools/FileTriage/filetriage.py /tmp/ft/planted
```
