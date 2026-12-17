"""Collect AWS security evidence and map each result to NIST and ISO controls.

    python3 collect.py [--profile NAME] [--region REGION] [--out DIR]

Exits 0 when every check passes and 1 otherwise, so it can gate a pipeline.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

import checks
import report

CONTROLS = Path(__file__).with_name("controls.json")


def run(ctx):
    results = []
    for check_id, check in checks.CHECKS.items():
        try:
            status, summary, evidence = check(ctx)
        except (ClientError, BotoCoreError) as err:
            # Usually a missing permission. Record it instead of stopping the run.
            status, summary, evidence = checks.ERROR, f"Could not run: {err}", {}
        results.append((check_id, status, summary, evidence))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Collect AWS security evidence mapped to NIST CSF 2.0, NIST SP 800-53 and ISO 27001:2022."
    )
    parser.add_argument("--profile", help="AWS CLI profile (default: your current credentials)")
    parser.add_argument("--region", help="region for regional calls (default: your configured region, else us-east-1)")
    parser.add_argument("--out", default="evidence", help="folder for reports (default: evidence/)")
    args = parser.parse_args(argv)

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    if not session.region_name:
        session = boto3.Session(profile_name=args.profile, region_name="us-east-1")
    account_id = session.client("sts").get_caller_identity()["Account"]
    ctx = checks.Context(session, account_id, datetime.now(timezone.utc))

    controls = json.loads(CONTROLS.read_text())
    results = run(ctx)
    built = report.build(results, ctx, session.region_name, controls)
    folder = report.write(built, args.out)

    for check_id, status, summary, _ in results:
        print(f"{status:<5}  {controls[check_id]['title']}: {summary}")
    print(f"\nEvidence written to {folder}/")
    return 0 if built["counts"]["PASS"] == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
