# BaselineDiff

Records users, enabled services, listening ports and hashes of key files, then
reports what changed. Linux and macOS (listening ports are TCP only on macOS).

```
pip install -e .
sudo python Tools/BaselineDiff/baselinediff.py snapshot -o baseline.json
sudo python Tools/BaselineDiff/baselinediff.py diff baseline.json
```

Take the baseline while the host is known good and store it somewhere else: an
attacker who can edit it can hide changes. `--file` adds paths to hash, `--root`
examines a mounted image (no ports there). Sections missing from either snapshot
are reported as `not-compared`, so compare live with live and image with image.
