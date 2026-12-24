# AWSExposureCheck

Reports public buckets, security groups open to the internet, users without MFA
and old access keys, from files you export. The tool itself needs no credentials.

```
mkdir exports
aws ec2 describe-security-groups > exports/groups.json          # once per region
aws s3api get-bucket-acl --bucket NAME > exports/NAME-acl.json
aws s3api get-bucket-policy --bucket NAME > exports/NAME-policy.json
aws iam generate-credential-report
aws iam get-credential-report > exports/credentials.json
aws iam list-access-keys --user-name NAME > exports/NAME-keys.json

pip install -e .
python Tools/AWSExposureCheck/awsexposurecheck.py exports/
```

Files are recognised by content, so names are free. Anything with no export is
listed as `not-checked`; that is not a pass. Account and bucket Block Public
Access settings are not taken into account, so a flagged ACL or policy may be
overridden by them. `--key-age` defaults to 90 days.
