"""One narrowly authorized SSM value read, restricted to known plaintext names."""

import re

from drystone.collect.aws._credential_reads import (
    InvalidCredentialSource,
    ReadLimit,
    collect_source,
    mapping,
    markers,
    rows,
)
from drystone.collect.base import Collector

_KEY = "ssm/credential_markers"
_ACTIONS = ("ssm:DescribeParameters", "ssm:GetParameters")
_PLAINTEXT = ("String", "StringList")
_NAME = re.compile(r"[A-Za-z0-9_./-]{1,1011}")


def _parameter_name(value):
    # Reject ARNs, versions, labels and synthetic Secrets Manager aliases. The
    # latter are not parameters: an SSM value read would dereference the secret.
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise InvalidCredentialSource
    if re.match(r"aws/reference/secretsmanager(?:/|$)", value.lstrip("/"), re.I):
        raise InvalidCredentialSource
    return value


def _scan(read):
    client = read.client
    selected, seen = {}, set()

    def metadata(page):
        limits = []
        for row in rows(page, "Parameters"):
            row = mapping(row)
            name = _parameter_name(row.get("Name"))
            kind = row.get("Type")
            if name in seen or kind not in (*_PLAINTEXT, "SecureString"):
                raise InvalidCredentialSource
            seen.add(name)
            if name.lstrip("/").lower().startswith(("aws", "ssm")):
                limits.append(ReadLimit.reserved_parameter_names)
            elif kind in _PLAINTEXT:
                selected[name] = kind
        return None, limits

    def values(page, batch):
        if rows(page, "InvalidParameters", optional=True):
            raise InvalidCredentialSource
        received = {}
        for row in rows(page, "Parameters"):
            row = mapping(row)
            name = _parameter_name(row.get("Name"))
            value = row.get("Value")
            if (
                name not in batch
                or name in received
                or row.get("Type") != selected[name]
                or not isinstance(value, str)
            ):
                raise InvalidCredentialSource
            received[name] = value
        if received.keys() != set(batch):
            raise InvalidCredentialSource
        return None, [
            mark
            for name in batch
            for mark in markers(name, "Value", received[name], hint_field=name)
        ]

    for _ in read.pages(
        "DescribeParameters", lambda **kw: client.describe_parameters(**kw), metadata, "NextToken"
    ):
        pass
    names = sorted(selected)
    for start in range(0, len(names), 10):
        batch = names[start : start + 10]
        read.call(
            _ACTIONS[1].split(":", 1)[1],
            lambda batch=batch: client.get_parameters(Names=batch, WithDecryption=False),
            lambda page, batch=batch: values(page, batch),
        )


class ParameterCredentialMarkersCollector(Collector):
    service = "ssm_credential_markers"
    produces = {_KEY: _ACTIONS}

    def collect(self, ctx):
        for region in ctx.regions:
            yield collect_source(ctx, region=region, key=_KEY, actions=_ACTIONS, scan=_scan)
