# aws-compliance-evidence

Checks an AWS account against a few security controls and writes a dated evidence report, with every result mapped to NIST CSF 2.0, NIST SP 800-53 Rev 5 and ISO/IEC 27001:2022 Annex A.

I wanted audit evidence to come straight from the account instead of from screenshots. Each run saves what it found under `evidence/<timestamp>/`, as JSON for tools and Markdown for people, so you can compare runs over time and hand a reviewer something they can check.

## What it checks

| Check | Passes when | NIST CSF 2.0 | NIST SP 800-53 | ISO 27001:2022 |
|---|---|---|---|---|
| Root user has MFA | MFA is enabled on the root user | PR.AA-03 | IA-2(1) | A.8.2, A.8.5 |
| Console users have MFA | every IAM user with a console password has an MFA device | PR.AA-03 | IA-2(1), IA-2(2) | A.8.5 |
| Access keys rotated within 90 days | no active access key is older than 90 days | PR.AA-01 | IA-5 | A.5.17 |
| Multi-region CloudTrail logging | at least one multi-region trail is logging | PR.PS-04 | AU-2, AU-12 | A.8.15 |
| S3 Block Public Access | it's on for the whole account, or on every bucket | PR.AA-05, PR.DS-01 | AC-3 | A.8.3 |
| S3 default encryption | every bucket has default encryption | PR.DS-01 | SC-28, SC-28(1) | A.8.24 |

AWS has encrypted every S3 bucket by default since January 2023, so the last check should pass on any real account. It's still worth running for the evidence it records: which buckets use S3-managed keys and which use KMS.

Every check only reads configuration. Nothing in the account changes.

## Run it in CloudShell

CloudShell already has Python and runs as your console user, so there are no access keys to create or paste anywhere.

```
git clone https://github.com/saisravanth-sajja/aws-compliance-evidence
cd aws-compliance-evidence
python3 collect.py
```

`boto3` is the only thing `collect.py` needs. If it's missing where you run it, `pip install boto3`.

The output looks like this:

```
FAIL   Root user has MFA: The root user does not have MFA enabled.
FAIL   Console users have MFA: 1 of 2 console users have no MFA device.
PASS   Access keys rotated within 90 days: No active access key is older than 90 days (1 checked).
PASS   Multi-region CloudTrail logging: account-trail: multi-region and logging.
FAIL   S3 Block Public Access: 1 of 2 buckets don't fully block public access, and the account-level setting isn't fully on.
PASS   S3 default encryption: Every bucket has default encryption (2 checked).

Evidence written to evidence/2026-12-15T184701Z/
```

It exits with 1 if any check fails or can't run, so it can gate a pipeline. If a permission is missing, that check is reported as ERROR and the rest still run.

Real reports contain your account ID and IAM user names, so `evidence/` is in `.gitignore`. Keep them out of public repos.

## Permissions

Read-only. The AWS managed policy `SecurityAudit` should cover it, or you can grant just these actions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:GetAccountSummary",
        "iam:ListUsers",
        "iam:GetLoginProfile",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetEncryptionConfiguration"
      ],
      "Resource": "*"
    }
  ]
}
```

## Try it without an AWS account

`demo.py` builds a small fake account with [moto](https://github.com/getmoto/moto), with some things set up well and some not, and runs the same checks against it:

```
pip install -r requirements.txt
python3 demo.py
```

The report it produced is in [`sample-report/`](sample-report/). The account ID there, 123456789012, is moto's fake one.

## About the mappings

The control IDs in `controls.json` are my judgment of which control each check gives evidence for. They aren't an official crosswalk. NIST publishes its own mappings between CSF 2.0 and SP 800-53 if you need the authoritative version.

ISO's control text is copyrighted, so this repo only uses control numbers. NIST publications are free to quote.

## Tests

```
pip install -r requirements.txt pytest
pytest
```

The tests run every check against moto, so they never touch a real account.

## What's next

- GuardDuty and Security Hub enabled in every region
- Access keys on the root user
- IAM password policy
- A diff between two evidence runs
