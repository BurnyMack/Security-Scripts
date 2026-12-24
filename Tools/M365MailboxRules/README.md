# M365MailboxRules

Looks for how a compromised mailbox is kept and hidden: rules forwarding mail
outside the organisation, rules that delete or bury messages, rules with
near-empty names, application consents and full-access grants.

Export from Microsoft Purview > Audit (CSV), or:

```
Search-UnifiedAuditLog -StartDate 1/1/2026 -EndDate 2/1/2026 -ResultSize 5000 | ConvertTo-Json > audit.json
```

```
pip install -e .
python Tools/M365MailboxRules/m365mailboxrules.py audit.json --internal-domain example.com
```

This shows changes recorded in the log. It does not list rules that already
existed before the period searched.
