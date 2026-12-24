# IOCExtract

Pulls IPs, domains, URLs, email addresses and MD5/SHA-1/SHA-256 hashes out of any
file, including binaries and defanged reports. Offline: nothing is looked up.

```
pip install -e .
python Tools/IOCExtract/iocextract.py report.txt --defang --output-format csv
```

Public indicators are reported as `low`; private addresses and internal names as
`info`. `--defang` prints `hxxp://bad[.]com` form; `--refang` (default) prints
live values.

Try it on generated samples:

```
python Tools/IOCExtract/make_sample.py /tmp/ioc && python Tools/IOCExtract/iocextract.py /tmp/ioc/report.txt
```
