"""Shared regexes for evidence keys, AWS regions, and IAM action names."""

import re

# Evidence key referencing a single logical collection, e.g. "iam/credential_report".
EVIDENCE_KEY = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+$")

# AWS region name, e.g. "eu-west-1", "us-gov-west-1", "us-iso-east-1".
AWS_REGION = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d+$")

# IAM action name, including hyphenated service prefixes.
IAM_ACTION = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9*]+$")
