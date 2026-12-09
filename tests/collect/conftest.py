"""Shared helpers for collector tests (no network, no moto: botocore.stub only)."""

import itertools
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.stub import Stubber

from drystone.collect.base import CollectionContext
from drystone.collect.session import make_client

FIXED_TIME = datetime(2026, 10, 8, 12, 0, 0, tzinfo=UTC)


@pytest.fixture()
def session():
    return boto3.Session(
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )


@pytest.fixture()
def ctx(session):
    return CollectionContext(
        session=session,
        account_id="123456789012",
        partition="aws",
        regions=("eu-west-1", "us-east-1"),
        clock=lambda: FIXED_TIME,
    )


def stubbed_client(session, service: str, region: str = "global", partition: str = "aws"):
    """Return (client, stubber) for a client created via Drystone's make_client."""
    client = make_client(session, service, region, partition)
    stubber = Stubber(client)
    stubber.activate()
    return client, stubber


def stepping_clock(step_seconds: int = 60):
    """Clock that advances by ``step_seconds`` on every call; deterministic timeline."""
    base = FIXED_TIME
    counter = itertools.count()

    def _clock():
        return base + timedelta(seconds=step_seconds * next(counter))

    return _clock
