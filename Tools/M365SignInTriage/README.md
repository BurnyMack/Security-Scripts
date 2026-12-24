# M365SignInTriage

Triage of Entra ID sign-in logs, offline: impossible travel, brute force and
password spraying, success after failures, and legacy authentication.

Export from Entra admin center > Sign-in logs > Download (JSON or CSV), then:

```
pip install -e .
python Tools/M365SignInTriage/m365signintriage.py InteractiveSignIns.json
```

`--max-speed` (900 km/h) applies when the export has coordinates; otherwise a
country change within `--travel-hours` (1) is reported. The logon thresholds are
the same flags as AuthBruteForce. VPNs and mobile carriers cause false travel
alerts, so check the addresses.
