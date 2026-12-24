# WinEventHunter

Hunts exported Windows event logs. Raw `.evtx` is not read; export first:

```
wevtutil qe Security /f:xml > security.xml
```

```
pip install -e .
python Tools/WinEventHunter/wineventhunter.py security.xml system.xml
```

| Events | Reported as |
|--------|-------------|
| 4625 / 4624 | brute force, password spraying, success after failures |
| 4720 | account created |
| 4728, 4732, 4756 | member added to a group (`high` for admin groups) |
| 7045 | service installed (`high` from temp, public or AppData paths) |
| 4698 | scheduled task created |
| 1102, 104 | log cleared |
| 4104 | suspicious PowerShell |

The logon thresholds are the same flags as AuthBruteForce. CSV from
`Get-WinEvent ... | Export-Csv` or Event Viewer's "Save as CSV" works too, but
fields are recovered from the English message text, so prefer XML. Use
`--dayfirst` for day/month/year dates.
