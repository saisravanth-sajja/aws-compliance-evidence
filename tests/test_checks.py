import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import checks
import collect
import report

REGION = "us-east-1"
FULL_BLOCK = {setting: True for setting in checks.BLOCK_PUBLIC_ACCESS_SETTINGS}


@pytest.fixture
def ctx():
    with mock_aws():
        session = boto3.Session(region_name=REGION)
        account_id = session.client("sts").get_caller_identity()["Account"]
        yield checks.Context(session, account_id, datetime.now(timezone.utc))


def add_console_user(ctx, name, mfa=False):
    iam = ctx.session.client("iam")
    iam.create_user(UserName=name)
    iam.create_login_profile(UserName=name, Password="Not-a-real-password-1!")
    if mfa:
        device = iam.create_virtual_mfa_device(VirtualMFADeviceName=name)["VirtualMFADevice"]
        iam.enable_mfa_device(
            UserName=name,
            SerialNumber=device["SerialNumber"],
            AuthenticationCode1="123456",
            AuthenticationCode2="654321",
        )


def make_trail(ctx, multi_region=True, logging=True):
    ctx.session.client("s3").create_bucket(Bucket="trail-logs")
    cloudtrail = ctx.session.client("cloudtrail")
    cloudtrail.create_trail(Name="account-trail", S3BucketName="trail-logs", IsMultiRegionTrail=multi_region)
    if logging:
        cloudtrail.start_logging(Name="account-trail")


# IAM

def test_root_without_mfa_fails(ctx):
    status, _, evidence = checks.root_mfa(ctx)
    assert status == checks.FAIL
    assert evidence == {"AccountMFAEnabled": 0}


def test_console_user_without_mfa_is_listed(ctx):
    add_console_user(ctx, "alice", mfa=True)
    add_console_user(ctx, "bob")
    status, summary, evidence = checks.console_users_mfa(ctx)
    assert status == checks.FAIL
    assert evidence["without_mfa"] == ["bob"]
    assert summary.startswith("1 of 2")


def test_users_without_a_console_password_are_skipped(ctx):
    ctx.session.client("iam").create_user(UserName="deploy-bot")
    status, _, evidence = checks.console_users_mfa(ctx)
    assert status == checks.PASS
    assert evidence["console_users"] == 0


def test_old_access_key_is_flagged_and_masked(ctx):
    iam = ctx.session.client("iam")
    iam.create_user(UserName="deploy-bot")
    key_id = iam.create_access_key(UserName="deploy-bot")["AccessKey"]["AccessKeyId"]
    ctx.now += timedelta(days=120)

    status, _, evidence = checks.access_key_age(ctx)
    assert status == checks.FAIL
    flagged = evidence["older_than_limit"][0]
    assert flagged["user"] == "deploy-bot"
    assert flagged["key"] == f"{key_id[:4]}...{key_id[-4:]}"
    assert key_id not in json.dumps(evidence)


def test_new_access_key_passes(ctx):
    iam = ctx.session.client("iam")
    iam.create_user(UserName="deploy-bot")
    iam.create_access_key(UserName="deploy-bot")
    status, _, evidence = checks.access_key_age(ctx)
    assert status == checks.PASS
    assert evidence["active_keys"] == 1


def test_inactive_keys_are_ignored(ctx):
    iam = ctx.session.client("iam")
    iam.create_user(UserName="deploy-bot")
    key_id = iam.create_access_key(UserName="deploy-bot")["AccessKey"]["AccessKeyId"]
    iam.update_access_key(UserName="deploy-bot", AccessKeyId=key_id, Status="Inactive")
    ctx.now += timedelta(days=120)
    status, _, evidence = checks.access_key_age(ctx)
    assert status == checks.PASS
    assert evidence["active_keys"] == 0


# CloudTrail

def test_logging_multi_region_trail_passes(ctx):
    make_trail(ctx)
    status, summary, _ = checks.cloudtrail_logging(ctx)
    assert status == checks.PASS
    assert "account-trail" in summary


@pytest.mark.parametrize("multi_region, logging", [(True, False), (False, True)])
def test_trail_must_be_multi_region_and_logging(ctx, multi_region, logging):
    make_trail(ctx, multi_region, logging)
    status, _, _ = checks.cloudtrail_logging(ctx)
    assert status == checks.FAIL


def test_no_trails_fails(ctx):
    status, summary, _ = checks.cloudtrail_logging(ctx)
    assert status == checks.FAIL
    assert summary == "No CloudTrail trails exist."


# S3

def test_bucket_without_block_public_access_fails(ctx):
    ctx.session.client("s3").create_bucket(Bucket="open-bucket")
    status, _, evidence = checks.s3_public_access(ctx)
    assert status == checks.FAIL
    assert evidence["not_fully_blocked"][0]["bucket"] == "open-bucket"


def test_bucket_level_block_passes(ctx):
    s3 = ctx.session.client("s3")
    s3.create_bucket(Bucket="private-bucket")
    s3.put_public_access_block(Bucket="private-bucket", PublicAccessBlockConfiguration=FULL_BLOCK)
    status, _, _ = checks.s3_public_access(ctx)
    assert status == checks.PASS


def test_account_level_block_covers_every_bucket(ctx):
    ctx.session.client("s3").create_bucket(Bucket="any-bucket")
    ctx.session.client("s3control").put_public_access_block(
        AccountId=ctx.account_id, PublicAccessBlockConfiguration=FULL_BLOCK
    )
    status, summary, _ = checks.s3_public_access(ctx)
    assert status == checks.PASS
    assert "whole account" in summary


def test_default_encryption_is_reported_per_bucket(ctx):
    s3 = ctx.session.client("s3")
    s3.create_bucket(Bucket="kms-bucket")
    s3.put_bucket_encryption(
        Bucket="kms-bucket",
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
    )
    status, _, evidence = checks.s3_default_encryption(ctx)
    assert status == checks.PASS
    assert evidence["default_encryption"] == {"kms-bucket": "aws:kms"}


# Running and reporting

def test_an_api_error_is_recorded_instead_of_crashing(ctx, monkeypatch):
    def denied(_ctx):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "not allowed"}}, "GetAccountSummary")

    monkeypatch.setitem(checks.CHECKS, "iam-root-mfa", denied)
    statuses = {check_id: status for check_id, status, _, _ in collect.run(ctx)}
    assert statuses["iam-root-mfa"] == checks.ERROR


def test_every_check_maps_to_all_three_frameworks():
    controls = json.loads(collect.CONTROLS.read_text())
    assert set(controls) == set(checks.CHECKS)
    for check_id, control in controls.items():
        for key, _ in report.FRAMEWORKS:
            assert control[key], f"{check_id} has no {key} mapping"


def test_report_folder_has_json_and_markdown(ctx, tmp_path):
    controls = json.loads(collect.CONTROLS.read_text())
    built = report.build(collect.run(ctx), ctx, REGION, controls)
    folder = report.write(built, tmp_path)

    saved = json.loads((folder / "evidence.json").read_text())
    assert saved["account_id"] == ctx.account_id
    assert len(saved["results"]) == len(checks.CHECKS)
    markdown = (folder / "report.md").read_text()
    assert "PR.AA-03" in markdown and "A.8.15" in markdown


def test_exit_code_is_1_when_a_check_fails(tmp_path):
    with mock_aws():
        assert collect.main(["--region", REGION, "--out", str(tmp_path)]) == 1
