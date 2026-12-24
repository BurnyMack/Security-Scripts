# SuperTimeline

Merges several sources into one timeline, sorted in UTC:

- JSON or CSV output of the other analysis tools
- Apache, IIS and syslog files
- any CSV with an ISO-8601 time column (`--time-column`)

```
pip install -e .
python Tools/AuthBruteForce/authbruteforce.py auth.log --output-format json > auth.json
python Tools/SuperTimeline/supertimeline.py auth.json access.log --output-format csv > timeline.csv
```

`--since` and `--until` trim the range; `--year` and `--tz` fill in what classic
syslog timestamps leave out. Entries without a time are dropped, with a count.
