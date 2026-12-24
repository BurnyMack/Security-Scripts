# EmailAnalyser

Checks a saved `.eml` for phishing signs without opening anything in it: delivery
path, SPF/DKIM/DMARC results, From/Reply-To/Return-Path mismatches, display-name
spoofing, links whose text differs from their target, and attachment SHA-256
hashes with risky types flagged.

```
pip install -e .
python Tools/EmailAnalyser/emailanalyser.py suspicious.eml --output-format json
```

Attachments are never written to disk and links are never fetched. URLs are
printed defanged. Authentication results come from the topmost
`Authentication-Results` header; anything lower could be forged by the sender.

Try it on generated samples:

```
python Tools/EmailAnalyser/make_sample.py /tmp/mail && python Tools/EmailAnalyser/emailanalyser.py /tmp/mail/phish.eml
```
