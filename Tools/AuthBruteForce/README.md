# AuthBruteForce

Finds three SSH attacks in `auth.log` or `secure`: brute force from one address,
password spraying across accounts, and a successful logon after many failures.

```
pip install -e .
python Tools/AuthBruteForce/authbruteforce.py /var/log/auth.log --year 2026
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--failures` / `--window` | 10 in 5 min | brute force |
| `--spray-users` | 5 accounts | spraying, within `--window` |
| `--success-after` / `--success-window` | 5 in 10 min | suspicious success |
| `--year`, `--tz` | current year, +00:00 | for timestamps that omit them |

Try it:

```
python Tools/AuthBruteForce/make_sample.py /tmp/auth && python Tools/AuthBruteForce/authbruteforce.py /tmp/auth/auth.log
```
