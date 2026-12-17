# Evidence report for account 123456789012

Generated 2026-12-17T17:47:01Z from us-east-1. 3 passed, 3 failed, 0 could not run.

| Check | Result | NIST CSF 2.0 | NIST SP 800-53 Rev 5 | ISO 27001:2022 |
|---|---|---|---|---|
| Root user has MFA | FAIL | PR.AA-03 | IA-2(1) | A.8.2, A.8.5 |
| Console users have MFA | FAIL | PR.AA-03 | IA-2(1), IA-2(2) | A.8.5 |
| Access keys rotated within 90 days | PASS | PR.AA-01 | IA-5 | A.5.17 |
| Multi-region CloudTrail logging | PASS | PR.PS-04 | AU-2, AU-12 | A.8.15 |
| S3 Block Public Access | FAIL | PR.AA-05, PR.DS-01 | AC-3 | A.8.3 |
| S3 default encryption | PASS | PR.DS-01 | SC-28, SC-28(1) | A.8.24 |

## Details

### Root user has MFA: FAIL

The root user does not have MFA enabled.

Why it matters: The root user can do anything in the account, so its password alone shouldn't be enough to sign in.

```json
{
  "AccountMFAEnabled": 0
}
```

### Console users have MFA: FAIL

1 of 2 console users have no MFA device.

Why it matters: A phished or reused password is the easiest way into a cloud console. MFA means a password alone isn't enough.

```json
{
  "console_users": 2,
  "without_mfa": [
    "bob"
  ]
}
```

### Access keys rotated within 90 days: PASS

No active access key is older than 90 days (1 checked).

Why it matters: Long-lived access keys end up in scripts, laptops and repos. Rotating them limits how long a leaked key stays useful.

```json
{
  "active_keys": 1,
  "limit_days": 90,
  "older_than_limit": []
}
```

### Multi-region CloudTrail logging: PASS

account-trail: multi-region and logging.

Why it matters: Without API logs in every region there's no record of who did what, and that record is the first thing an investigation needs.

```json
{
  "trails": [
    {
      "name": "account-trail",
      "home_region": "us-east-1",
      "multi_region": true,
      "logging": true
    }
  ]
}
```

### S3 Block Public Access: FAIL

1 of 2 buckets don't fully block public access, and the account-level setting isn't fully on.

Why it matters: Block Public Access stops a mistaken bucket policy or ACL from making data public.

```json
{
  "account_level": null,
  "buckets": 2,
  "not_fully_blocked": [
    {
      "bucket": "example-public-assets",
      "settings_off": [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets"
      ]
    }
  ]
}
```

### S3 default encryption: PASS

Every bucket has default encryption (2 checked).

Why it matters: Default encryption means every new object is encrypted at rest without anyone having to ask for it.

```json
{
  "default_encryption": {
    "example-cloudtrail-logs": "aws:kms",
    "example-public-assets": "AES256"
  }
}
```
