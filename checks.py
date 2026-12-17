"""Security checks against an AWS account.

Each check takes a Context and returns (status, summary, evidence). The checks
only read configuration. None of them change anything in the account.
"""

from dataclasses import dataclass
from datetime import datetime

from botocore.exceptions import ClientError

PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"
MAX_KEY_AGE_DAYS = 90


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


CHECKS = {
    "iam-root-mfa": root_mfa,
    "iam-console-users-mfa": console_users_mfa,
    "iam-access-key-age": access_key_age,
}
