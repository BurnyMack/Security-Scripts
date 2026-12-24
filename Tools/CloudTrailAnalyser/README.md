# CloudTrailAnalyser

Flags risky activity in CloudTrail exports, offline: root user calls, logging or
detection being switched off, new users and keys, bursts of denied calls, and
(with `--allowed-regions`) activity where you do not work.

```
pip install -e .
python Tools/CloudTrailAnalyser/cloudtrailanalyser.py logs/ --allowed-regions eu-west-2,us-east-1
```

Accepts delivered `.json` / `.json.gz` files, directories of them, and the output
of `aws cloudtrail lookup-events`. Global services log in `us-east-1`, so include
it. `--denied` (10) and `--window` (5 minutes) set the burst threshold.
