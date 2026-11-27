import json
import os

import boto3
import yaml

BUCKET = os.environ["STATEMENT_BUCKET"]


def handler(event, context):
    """Render a payment statement from a YAML template posted by the client."""
    template = yaml.load(event.get("body") or "", Loader=yaml.FullLoader)  # CVE-2020-14343 on PyYAML < 5.4
    s3 = boto3.client("s3")
    key = f"statements/{template.get('customer_id', 'unknown')}.json"
    obj = s3.get_object(Bucket=BUCKET, Key=key)
    return {"statusCode": 200, "body": json.dumps({"statement": obj["Body"].read().decode()})}
