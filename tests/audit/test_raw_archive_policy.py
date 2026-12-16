"""Require a response archive decision for each AWS collector operation."""

import ast
import gzip
import json
from datetime import UTC, datetime
from functools import cache
from importlib import import_module
from pathlib import Path

from botocore.session import Session

from drystone.audit.raw import RawApiRecorder
from drystone.audit.raw_archive_policy import (
    COLLECTOR_PROTECTED,
    KNOWN_GAPS,
    REQUIRED_PROJECTIONS,
    SAFE_AS_RETURNED,
)
from drystone.collect.aws import Ec2ImagesCollector, default_collectors, inventory_collectors

# The recorder keys on botocore model names, not IAM authorization names.
_SERVICE_ALIASES = {
    "access-analyzer": "accessanalyzer",
    "elasticfilesystem": "efs",
    "sso": "sso-admin",
}
_S3_ALIASES = {
    "ListAllMyBuckets": ("s3", "ListBuckets"),
    "GetBucketObjectLockConfiguration": ("s3", "GetObjectLockConfiguration"),
    "GetBucketPublicAccessBlock": ("s3", "GetPublicAccessBlock"),
    "GetAccountPublicAccessBlock": ("s3control", "GetPublicAccessBlock"),
    "GetEncryptionConfiguration": ("s3", "GetBucketEncryption"),
    "GetLifecycleConfiguration": ("s3", "GetBucketLifecycleConfiguration"),
    "GetReplicationConfiguration": ("s3", "GetBucketReplication"),
    "ListAccessPoints": ("s3control", "ListAccessPoints"),
    "GetAccessPoint": ("s3control", "GetAccessPoint"),
    "GetAccessPointPolicy": ("s3control", "GetAccessPointPolicy"),
}
# One IAM GET permission covers several SDK calls. Expand it by evidence key.
_API_GATEWAY_GET = {
    "apigateway/rest_api_access": (("apigateway", "GetRestApis"), ("apigateway", "GetResources")),
    "apigatewayv2/api_access": (
        ("apigatewayv2", "GetApis"),
        ("apigatewayv2", "GetRoutes"),
        ("apigatewayv2", "GetIntegrations"),
    ),
    "apigateway/domain_names": (("apigateway", "GetDomainNames"),),
    "apigatewayv2/domain_names": (("apigatewayv2", "GetDomainNames"),),
    "apigateway/stages": (("apigateway", "GetRestApis"), ("apigateway", "GetStages")),
    "apigatewayv2/stages": (("apigatewayv2", "GetApis"), ("apigatewayv2", "GetStages")),
    "apigateway/stage_logging": (
        ("apigateway", "GetRestApis"),
        ("apigateway", "GetStages"),
        ("apigatewayv2", "GetApis"),
        ("apigatewayv2", "GetStages"),
    ),
    "inventory/apigateway_rest_apis": (("apigateway", "GetRestApis"),),
    "inventory/apigatewayv2_apis": (("apigatewayv2", "GetApis"),),
}


def _sdk_operations(key, action):
    service, operation = action.split(":")
    if action == "apigateway:GET":
        return _API_GATEWAY_GET[key]
    if service == "elasticloadbalancing":
        prefix = key.removeprefix("inventory/").split("/", 1)[0]
        if prefix == "elasticloadbalancingv2_load_balancers":
            prefix = "elbv2"
        elif prefix == "elasticloadbalancing_load_balancers":
            prefix = "elb"
        assert prefix in {"elb", "elbv2"}, key
        return ((prefix, operation),)
    if service == "s3" and operation in _S3_ALIASES:
        return (_S3_ALIASES[operation],)
    return ((_SERVICE_ALIASES.get(service, service), operation),)


def _recorded_operations():
    session = Session()
    model = cache(session.get_service_model)  # local botocore data; no clients or credentials
    operations = set()
    for collector in (*default_collectors(), *inventory_collectors(), Ec2ImagesCollector({})):
        for key, actions in collector.produces.items():
            for action in actions:
                for service, operation in _sdk_operations(key, action):
                    assert operation in model(service).operation_names, (key, action)
                    operations.add((collector.service, service, operation))
    return operations


# An unknown member with a non-secret name survives generic field-name redaction.
_PROBE_VALUE = "synthetic raw archive coverage probe"


def _capture_probe(recorder, route):
    collector, service, operation = route
    recorder.collector = collector
    now = recorder.clock()
    recorder.capture(
        service=service,
        operation=operation,
        region="us-east-1",
        client_region=None,
        endpoint_url=None,
        params={},
        started_at=now,
        finished_at=now,
        http_status=200,
        response_metadata={},
        response={"ArchiveCoverageProbe": _PROBE_VALUE},
        error=None,
    )


def test_raw_archive_operations_have_a_reviewed_decision(tmp_path):
    operations = _recorded_operations()
    recorder = RawApiRecorder(
        tmp_path, clock=lambda: datetime(2026, 1, 1, tzinfo=UTC), version="test"
    )
    # Exercise the actual write path, including collector-specific dispatch and precedence.
    for route in sorted(operations):
        _capture_probe(recorder, route)
    recorder.write_index()
    index = json.loads((tmp_path / "raw" / "index.json").read_text(encoding="utf-8"))
    unprojected = set()
    captured = set()
    for entry in index:
        route = (entry["collector"], entry["service"], entry["operation"])
        captured.add(route)
        with gzip.open(tmp_path / entry["path"], "rt", encoding="utf-8") as file:
            if _PROBE_VALUE in json.dumps(json.load(file)["response"]):
                unprojected.add(route)
    assert captured == operations

    reviewed = SAFE_AS_RETURNED.keys() | KNOWN_GAPS.keys() | COLLECTOR_PROTECTED.keys()
    problems = {
        "required projections not recorded": REQUIRED_PROJECTIONS - captured,
        "required projections not applied": REQUIRED_PROJECTIONS & unprojected,
        "unreviewed raw routes": unprojected - reviewed,
        "listed both as safe and as a gap": SAFE_AS_RETURNED.keys() & KNOWN_GAPS.keys(),
        "listed but no longer recorded": reviewed - operations,
        "listed but now projected": reviewed & (operations - unprojected),
    }
    details = "\n".join(
        f"{problem}: {sorted(routes)}" for problem, routes in problems.items() if routes
    )
    assert not details, f"Raw archive policy mismatch:\n{details}"


def test_collector_protected_routes_are_recorded_and_not_gaps():
    operations = _recorded_operations()
    overlaps = {
        "listed as a known gap": COLLECTOR_PROTECTED.keys() & KNOWN_GAPS.keys(),
        "listed as safe as returned": COLLECTOR_PROTECTED.keys() & SAFE_AS_RETURNED.keys(),
        "listed as a required projection": COLLECTOR_PROTECTED.keys() & REQUIRED_PROJECTIONS,
        "listed but no longer recorded": COLLECTOR_PROTECTED.keys() - operations,
    }
    details = "\n".join(
        f"{problem}: {sorted(routes)}" for problem, routes in overlaps.items() if routes
    )
    assert not details, f"Collector-protected policy mismatch:\n{details}"


def test_collector_protected_routes_name_a_guard_and_a_proving_test():
    repo_root = Path(__file__).resolve().parents[2]
    problems = []
    for route, (guard, reason, (proof_file, proof_test)) in COLLECTOR_PROTECTED.items():
        module_name, _, symbol = guard.partition(":")
        if not reason or not hasattr(import_module(module_name), symbol):
            problems.append((route, guard))
        tree = ast.parse((repo_root / proof_file).read_text(encoding="utf-8"))
        if not any(
            isinstance(node, ast.FunctionDef) and node.name == proof_test for node in tree.body
        ):
            problems.append((route, proof_file, proof_test))
    assert not problems, f"Collector-protected routes without a live guard or proof: {problems}"
