<div align="center">
  <img src="https://github.com/BurnyMack/Security-Scripts/blob/main/assets/Security%20Scripts.png" alt="GitHub Logo">
</div>

## [About]()
This project is a repository containing various scripts, CLI tools and integrations relating to cybersecurity IR and operational processes. 

## [Getting Started]()

To get started, simply clone the repository to your local machine by running the following command:

```
git clone https://github.com/BurnyMack/Security-Scripts.git
```

## [Analysis tools]()

Offline Python tools for investigating what you have collected. Each has its own README,
prints text, JSON or CSV, never executes or fetches what it reads, and can generate a
sample to try it on:

```
pip install -e . olefile
python Tools/IOCExtract/make_sample.py /tmp/demo
python Tools/IOCExtract/iocextract.py /tmp/demo/report.txt
```

| Area | Tool | What it does |
|---|---|---|
| Phishing and files | [EmailAnalyser](Tools/EmailAnalyser) | Headers, SPF/DKIM/DMARC, spoofing, links and attachments of a `.eml` |
| | [IOCExtract](Tools/IOCExtract) | IPs, domains, URLs, emails and hashes from any file |
| | [FileTriage](Tools/FileTriage) | Hashes, real file type, entropy and telling strings |
| | [DocCheck](Tools/DocCheck) | Macros and active content in Office and PDF files |
| Detection and timelines | [AuthBruteForce](Tools/AuthBruteForce) | SSH brute force, spraying and success after failures |
| | [WinEventHunter](Tools/WinEventHunter) | Exported Windows event logs |
| | [WebAttackDetector](Tools/WebAttackDetector) | SQL injection, traversal, scanners and webshells in web logs |
| | [SuperTimeline](Tools/SuperTimeline) | Logs and findings merged into one UTC timeline |
| Persistence and network | [PersistenceHunter](Tools/PersistenceHunter) | Autostart entries on a host, image or Windows export |
| | [BaselineDiff](Tools/BaselineDiff) | What changed in users, services, ports and key files |
| | [PcapSummary](Tools/PcapSummary) | Talkers, DNS, HTTP, TLS names and odd ports |
| | [BeaconDetector](Tools/BeaconDetector) | Periodic callbacks and DNS tunnelling |
| Cloud | [CloudTrailAnalyser](Tools/CloudTrailAnalyser) | Risky activity in CloudTrail |
| | [AWSExposureCheck](Tools/AWSExposureCheck) | Public buckets, open security groups, weak credentials |
| | [M365SignInTriage](Tools/M365SignInTriage) | Impossible travel, spraying and legacy authentication |
| | [M365MailboxRules](Tools/M365MailboxRules) | Forwarding and hiding rules, app consents |

A finding is a lead to investigate, and no findings does not mean a system is clean.

## [License]()

This repository is licensed under the MIT License. Please see the LICENSE file for more information.

## [Disclaimer]()

'Malware' within this repository is fairly benign. The intention of this code is to test security control boundaries, either improving the malware or the control. This code is for testing and researching purposes only. No permission is provided to use this code for anything malicious.

I shall not be liable for any indirect, incidental, special, consequential or punitive damages, or any loss of profits or revenue, whether incurred directly or indirectly, or any loss of data, use, goodwill, or other intangible losses, resulting from (i) your access to this resource and/or inability to access this resource; (ii) any conduct or content of any third party referenced by this resource, including without limitation, any defamatory, offensive or illegal conduct or other users or third parties; (iii) any content obtained from this resource.

Enjoy
