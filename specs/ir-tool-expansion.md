# Feature Specification: IR Tool Expansion

## 1. Executive Summary

- **User Problem**: The repo collects evidence and parses web/system logs, but has little to
  analyse what was collected. There is nothing for phishing and suspicious files, detections
  and timelines, persistence and network captures, or cloud investigations. Analysts fall back
  on manual review or third-party services. The users are the author on IR cases, lab learners,
  employers reading the portfolio, and other analysts.
- **Success Criteria**: Sixteen offline Python tools that each find every planted finding in a
  synthetic sample, stay quiet on a clean one, survive hostile input, and are documented and
  green in CI. The criteria in section 4 are the definition of done.

### Scope

| Stage | Area | Tools |
|---|---|---|
| 1 | Phishing and file triage | email analyser, IOC extractor, file triage, document checker |
| 2 | Detection and timelines | auth brute-force, Windows event hunter, web attack detector, super-timeline |
| 3 | Persistence and network | persistence hunter, baseline and diff, PCAP summariser, beacon and DNS tunnel detector |
| 4 | Cloud IR | CloudTrail analyser, AWS exposure check, M365 sign-in triage, M365 mailbox rules |

**Non-goals**

- No network lookups or enrichment, and no live AWS or M365 API calls.
- No remediation, deletion or other changes on a scanned host.
- No raw `.evtx` parsing. Windows events are read from XML or CSV exports.
- No GUI. No changes to `Malware/`.

## 2. User Stories

- **As an analyst handling a reported phish**, I want the headers, links, attachments and IOCs
  pulled out without opening anything, so I can decide quickly whether it is malicious.
- **As an analyst with a set of logs**, I want likely attacks flagged and events merged into one
  UTC timeline, so I can see what happened and in what order.
- **As a responder on a suspect host**, I want persistence points and changes since a baseline
  listed without altering the host, so the evidence stays intact.
- **As a responder with a packet capture**, I want talkers, names and periodic callbacks
  summarised, so I know where to look first.
- **As a cloud responder**, I want exported AWS and M365 data checked offline, so no case data
  or credentials leave my machine.
- **As a lab learner or employer**, I want each tool to have a sample and a README, so I can run
  it and see what it finds.

## 3. Technical Requirements

- [ ] Each tool is a Python 3.11+ CLI under `Tools/<Name>/` with `README.md` and `tests/`.
- [ ] Each uses `secscripts.cli`, `secscripts.output` and `secscripts.log`, with the shared
      flags and exit codes (0 success, 1 handled error, 2 usage error).
- [ ] Standard library first. A third-party package is added only where the standard library
      cannot do the job, and is pinned in `requirements.txt` and the `test` extra.
- [ ] Each tool has synthetic fixtures: one with planted findings and one clean. Fixtures hold
      no real data and no live malware.
- [ ] All input is treated as hostile: never executed, rendered or fetched.
- [ ] Anything shared between tools (finding record, output sanitising, size limits) goes in
      `secscripts` and is built first.
- [ ] The web attack detector reuses the `LogParse` parsers.
- [ ] Findings use one record defined in `secscripts`: timestamp (UTC), tool, severity,
      category, source, summary, details. The super-timeline reads it directly.
- [ ] The PCAP and beacon tools share a standard-library pcap and pcapng reader.
- [ ] Detection thresholds have documented defaults and command-line overrides, with tests on
      both sides of each boundary.
- [ ] Each stage reaches `main` through its own pull request, shared helpers in the first.

## 4. Acceptance Criteria

Each applies to all sixteen tools.

- [ ] **AC-01 Detects.** Test: run on the planted sample. Fails if any planted finding is missed.
- [ ] **AC-02 Quiet.** Test: run on the clean sample. Fails if anything is reported as a finding.
- [ ] **AC-03 Bad input.** Test: empty, truncated, binary and missing inputs. Fails on a
      traceback or an exit code other than 1. Malformed lines in an otherwise valid log are
      skipped and counted instead.
- [ ] **AC-04 Consistent CLI.** Test: `--help`, `--version` and every output format. Fails if a
      shared flag is missing or output does not parse.
- [ ] **AC-05 Hostile content.** Test: inputs with terminal escape codes, spreadsheet formulas,
      zip bombs and path-traversal attachment names. Fails if escape codes reach the terminal,
      CSV cells execute, memory is unbounded, or a file is written outside the output folder.
- [ ] **AC-06 Offline and read-only.** Test: block network access and hash inputs before and
      after. Fails if a connection is attempted or an input or scanned file changes.
- [ ] **AC-07 Documented and clean.** Test: README present, `ruff check`, `ruff format --check`
      and `pytest` in CI. Fails if a README is missing or CI is red.

## Open Questions

| ID | Question | Status | Answer |
|---|---|---|---|
| OQ-01 | How is packet capture read, given `dpkt_fix` is excluded from CI because it does not build? | resolved | 2026-12-24: own standard-library reader for pcap and pcapng (Ethernet, IP, TCP, UDP, DNS, TLS server names), shared by the PCAP and beacon tools. No new dependency. |
| OQ-02 | How are detection thresholds (failed logins, beacon regularity, DNS name length) set? | resolved | 2026-12-24: documented defaults, each overridable by a command-line flag. Tests cover both sides of each boundary. |
| OQ-03 | Do the tools share one finding record format? | resolved | 2026-12-24: yes. One finding record defined in `secscripts`: timestamp (UTC), tool, severity, category, source, summary, details. |
| OQ-04 | How does the work reach `main`? | resolved | 2026-12-24: one pull request per stage, shared helpers in the first. |
