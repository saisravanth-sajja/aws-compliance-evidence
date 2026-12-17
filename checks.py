"""Security checks against an AWS account.

Each check takes a Context and returns (status, summary, evidence). The checks
only read configuration. None of them change anything in the account.
"""

from dataclasses import dataclass
from datetime import datetime

from botocore.exceptions import ClientError

PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"
MAX_KEY_AGE_DAYS = 90
BLOCK_PUBLIC_ACCESS_SETTINGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


@dataclass
class Context:
    session: object  # boto3.Session
    account_id: str
    now: datetime


def error_code(err):
    return err.response.get("Error", {}).get("Code", "")


def mask_key(key_id):
    """Keep enough of an access key ID to find it, without printing all of it."""
    return f"{key_id[:4]}...{key_id[-4:]}"


def iam_users(iam):
    for page in iam.get_paginator("list_users").paginate():
        yield from page["Users"]


# IAM

def root_mfa(ctx):
    summary = ctx.session.client("iam").get_account_summary()["SummaryMap"]
    enabled = summary.get("AccountMFAEnabled", 0) == 1
    evidence = {"AccountMFAEnabled": int(enabled)}
    if enabled:
        return PASS, "The root user has MFA enabled.", evidence
    return FAIL, "The root user does not have MFA enabled.", evidence


def console_users_mfa(ctx):
    iam = ctx.session.client("iam")
    console_users, without_mfa = [], []
    for user in iam_users(iam):
        name = user["UserName"]
        try:
            iam.get_login_profile(UserName=name)
        except ClientError as err:
            if error_code(err) == "NoSuchEntity":
                continue  # no console password, so console MFA doesn't apply
            raise
        console_users.append(name)
        if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
            without_mfa.append(name)

    evidence = {"console_users": len(console_users), "without_mfa": without_mfa}
    if without_mfa:
        return FAIL, f"{len(without_mfa)} of {len(console_users)} console users have no MFA device.", evidence
    if not console_users:
        return PASS, "No IAM users have a console password.", evidence
    return PASS, f"Every console user has an MFA device ({len(console_users)} checked).", evidence


def access_key_age(ctx):
    iam = ctx.session.client("iam")
    active, too_old = 0, []
    for user in iam_users(iam):
        for key in iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]:
            if key["Status"] != "Active":
                continue
            active += 1
            age = (ctx.now - key["CreateDate"]).days
            if age > MAX_KEY_AGE_DAYS:
                too_old.append({"user": user["UserName"], "key": mask_key(key["AccessKeyId"]), "age_days": age})

    evidence = {"active_keys": active, "limit_days": MAX_KEY_AGE_DAYS, "older_than_limit": too_old}
    if too_old:
        return FAIL, f"{len(too_old)} of {active} active access keys are older than {MAX_KEY_AGE_DAYS} days.", evidence
    if not active:
        return PASS, "There are no active access keys.", evidence
    return PASS, f"No active access key is older than {MAX_KEY_AGE_DAYS} days ({active} checked).", evidence


# CloudTrail

def cloudtrail_logging(ctx):
    cloudtrail = ctx.session.client("cloudtrail")
    trails = {}
    # describe_trails also returns trails whose home is another region, so a
    # multi-region trail is found whichever region this runs in.
    for trail in cloudtrail.describe_trails()["trailList"]:
        arn = trail["TrailARN"]
        if arn in trails:
            continue
        status = cloudtrail.get_trail_status(Name=arn)
        trails[arn] = {
            "name": trail["Name"],
            "home_region": trail.get("HomeRegion"),
            "multi_region": trail.get("IsMultiRegionTrail", False),
            "logging": status.get("IsLogging", False),
        }

    logging = [t["name"] for t in trails.values() if t["multi_region"] and t["logging"]]
    evidence = {"trails": list(trails.values())}
    if logging:
        return PASS, f"{', '.join(logging)}: multi-region and logging.", evidence
    if trails:
        return FAIL, f"{len(trails)} trail(s) found, but none is both multi-region and logging.", evidence
    return FAIL, "No CloudTrail trails exist.", evidence


# S3

def _all_on(config):
    return all(config.get(setting) for setting in BLOCK_PUBLIC_ACCESS_SETTINGS)


def _account_public_access_block(ctx):
    s3control = ctx.session.client("s3control")
    try:
        return s3control.get_public_access_block(AccountId=ctx.account_id)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if error_code(err) == "NoSuchPublicAccessBlockConfiguration":
            return {}
        raise


def s3_public_access(ctx):
    s3 = ctx.session.client("s3")
    buckets = [bucket["Name"] for bucket in s3.list_buckets()["Buckets"]]
    account_config = _account_public_access_block(ctx)
    if _all_on(account_config):
        evidence = {"account_level": account_config, "buckets": len(buckets)}
        return PASS, f"Block Public Access is on for the whole account ({len(buckets)} buckets).", evidence

    not_blocked = []
    for name in buckets:
        try:
            config = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as err:
            if error_code(err) != "NoSuchPublicAccessBlockConfiguration":
                raise
            config = {}
        off = [setting for setting in BLOCK_PUBLIC_ACCESS_SETTINGS if not config.get(setting)]
        if off:
            not_blocked.append({"bucket": name, "settings_off": off})

    evidence = {"account_level": account_config or None, "buckets": len(buckets), "not_fully_blocked": not_blocked}
    if not_blocked:
        return FAIL, (f"{len(not_blocked)} of {len(buckets)} buckets don't fully block public access, "
                      "and the account-level setting isn't fully on."), evidence
    if not buckets:
        return PASS, "There are no S3 buckets.", evidence
    return PASS, f"The account-level setting isn't fully on, but every bucket blocks public access ({len(buckets)} checked).", evidence


def s3_default_encryption(ctx):
    s3 = ctx.session.client("s3")
    algorithms, unencrypted = {}, []
    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        try:
            rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            default = rules[0].get("ApplyServerSideEncryptionByDefault", {})
            algorithms[name] = default.get("SSEAlgorithm", "unknown")
        except ClientError as err:
            if error_code(err) != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            algorithms[name] = None
            unencrypted.append(name)

    evidence = {"default_encryption": algorithms}
    if unencrypted:
        return FAIL, f"{len(unencrypted)} of {len(algorithms)} buckets have no default encryption.", evidence
    if not algorithms:
        return PASS, "There are no S3 buckets.", evidence
    return PASS, f"Every bucket has default encryption ({len(algorithms)} checked).", evidence


CHECKS = {
    "iam-root-mfa": root_mfa,
    "iam-console-users-mfa": console_users_mfa,
    "iam-access-key-age": access_key_age,
    "cloudtrail-multi-region-logging": cloudtrail_logging,
    "s3-public-access-blocked": s3_public_access,
    "s3-default-encryption": s3_default_encryption,
}
