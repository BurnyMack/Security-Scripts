# BeaconDetector

Looks for two signs of command and control in a capture: connections at regular
intervals, and DNS names that carry data.

```
pip install -e .
python Tools/BeaconDetector/beacondetector.py capture.pcap
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--min-connections` | 10 | connections needed for a beacon |
| `--max-jitter` | 0.1 | interval standard deviation / mean |
| `--min-interval` | 1 s | ignore faster repeats |
| `--label-length` / `--name-length` | 50 / 100 | suspiciously long DNS names |
| `--entropy` / `--entropy-length` | 4.0 / 20 | random-looking labels |

Update checkers and monitoring agents are periodic too, so confirm the process
behind a beacon. Implants that add heavy random jitter will need a larger
`--max-jitter`, or will be missed.
