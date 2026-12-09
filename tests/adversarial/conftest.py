"""Builders and a snapshot runner for the adversarial IAM suite.

Every case in ``test_iam.py`` is decided by an in-memory snapshot: no fixture
folders, no AWS. The runner discovers the shipped check and runs it exactly the
way the CLI does, so a regression here is a regression in a real audit.

Module-level configuration of a check (declared accounts, required boundaries)
has to be patched through ``loaded_check(...).execute.__globals__``: the runner
imports check modules by file path, so importing the module in a test would patch
a different object than the one that runs.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


def doc(*statements: Mapping[str, Any]) -> dict[str, Any]:
    """A policy document from bare statements."""
    return {"Version": "2012-10-17", "Statement": [dict(statement) for statement in statements]}


def allow(
    action: str | Sequence[str],
    resource: str | Sequence[str] = "*",
    condition: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Action": _list(action),
        "Resource": _list(resource),
    }
    if condition is not None:
        statement["Condition"] = dict(condition)
    return statement


def deny(
    action: str | Sequence[str],
    resource: str | Sequence[str] = "*",
    condition: Mapping[str, Any] | None = None,
    *,
    not_resource: str | Sequence[str] | None = None,
) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Deny", "Action": _list(action)}
    if not_resource is not None:
        statement["NotResource"] = _list(not_resource)
    else:
        statement["Resource"] = _list(resource)
    if condition is not None:
        statement["Condition"] = dict(condition)
    return statement


def _list(value: str | Sequence[str]) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


def managed_policy(arn: str, document: Mapping[str, Any] | None) -> dict[str, Any]:
    """An AWS-managed policy document collected by iam/managed_policy_documents."""
    return {"Arn": arn, "DefaultVersionId": "v1", "Document": document}


def aws_managed(name: str, partition: str = "aws") -> str:
    return f"arn:{partition}:iam::aws:policy/{name}"
