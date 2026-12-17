"""See a report without an AWS account.

Builds a small fake account with moto, with some things set up well and some
not, then runs the same checks against it. Nothing here talks to real AWS.

    pip install -r requirements.txt
    python3 demo.py
"""

import sys

import boto3
from moto import mock_aws

import checks
import collect

REGION = "us-east-1"
FULL_BLOCK = {setting: True for setting in checks.BLOCK_PUBLIC_ACCESS_SETTINGS}


def build_fake_account():
    iam = boto3.client("iam", region_name=REGION)
    # alice signs in to the console with MFA, bob signs in without it,
    # and deploy-bot is a service user with an access key.
    for name in ("alice", "bob"):
        iam.create_user(UserName=name)
        iam.create_login_profile(UserName=name, Password="Not-a-real-password-1!")
    device = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice")["VirtualMFADevice"]
    iam.enable_mfa_device(
        UserName="alice",
        SerialNumber=device["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )
    iam.create_user(UserName="deploy-bot")
    iam.create_access_key(UserName="deploy-bot")

    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="example-cloudtrail-logs")
    s3.put_public_access_block(Bucket="example-cloudtrail-logs", PublicAccessBlockConfiguration=FULL_BLOCK)
    s3.create_bucket(Bucket="example-public-assets")  # left without Block Public Access
    # Real S3 has encrypted every bucket by default since January 2023, and moto
    # doesn't, so set it here to match what a real account would report.
    for bucket, algorithm in (("example-cloudtrail-logs", "aws:kms"), ("example-public-assets", "AES256")):
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algorithm}}]},
        )

    cloudtrail = boto3.client("cloudtrail", region_name=REGION)
    cloudtrail.create_trail(Name="account-trail", S3BucketName="example-cloudtrail-logs", IsMultiRegionTrail=True)
    cloudtrail.start_logging(Name="account-trail")


def main():
    with mock_aws():
        build_fake_account()
        return collect.main(["--region", REGION, "--out", "sample-report"])


if __name__ == "__main__":
    sys.exit(main())
