"""Access, logging, container, organization and security raw archive: closed projections.

Reads are served through botocore's before-call hook and collected by the production collectors
inside take_snapshot. Expected kept members follow the evidence built in each collector module.
"""

import collections
import copy
import gzip
import json
import urllib.parse

import boto3
import pytest
from botocore.awsrequest import AWSResponse

from drystone.audit import services_archive as archive
from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws.accessanalyzer import AccessAnalyzerCollector
from drystone.collect.aws.cloudwatch import CloudWatchCollector
from drystone.collect.aws.directory_event_topics import DirectoryEventTopicsCollector
from drystone.collect.aws.ecr import EcrCollector
from drystone.collect.aws.identity_center import IdentityCenterCollector
from drystone.collect.aws.organizations import OrganizationsCollector
from drystone.collect.aws.rds_event_subscriptions import (
    RdsEventSubscriptionsCollector,
    topic_token,
)
from drystone.collect.aws.security_services import SecurityServicesCollector
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.conftest import FIXED_TIME

REGION = "us-east-1"
ACCOUNT = "123456789012"
EXTERNAL_ACCOUNT = "210987654321"
DIGEST = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
TOKEN = "dropped-pagination-token-marker"
REQUEST_ID = "dropped-response-metadata-request-id-marker"
DENIAL_MARKER = "dropped-denial-message-marker"
DESCRIPTION = "dropped-description-marker"
ACCOUNT_LIST_MARKER = "dropped-account-list-marker"
POLICY_JSON = '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*"}]}'
POLICY_CONTENT = urllib.parse.quote(POLICY_JSON)
REPO_POLICY = '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*"}]}'
LIFECYCLE_POLICY = (
    '{"rules": [{"rulePriority": 1, "selection": {"countType": "imageCountMoreThan"}}]}'
)
OWN_TOPIC = f"arn:aws:sns:{REGION}:{ACCOUNT}:own-topic-marker"
EXTERNAL_TOPIC = f"arn:aws:sns:{REGION}:{EXTERNAL_ACCOUNT}:external-topic-marker"

BY_LABEL = {
    "access-analyzer": AccessAnalyzerCollector,
    "cloudwatch": CloudWatchCollector,
    "directory_event_topics": DirectoryEventTopicsCollector,
    "ecr": EcrCollector,
    "organizations": OrganizationsCollector,
    "rds_event_subscriptions": RdsEventSubscriptionsCollector,
    "security-services": SecurityServicesCollector,
    "sso-admin": IdentityCenterCollector,
}


def _meta(**extra):
    return {"ResponseMetadata": {"HTTPStatusCode": 200, "RequestId": REQUEST_ID}, **extra}


def _policies(params):
    target = params["TargetId"]
    if params.get("NextToken") == TOKEN:
        return _meta(
            Policies=[{"Id": f"p-{target}-2", "Name": "second", "Description": DESCRIPTION}]
        )
    return _meta(
        Policies=[{"Id": f"p-{target}-1", "Name": "first", "Description": DESCRIPTION}],
        NextToken=TOKEN,
    )


def _describe_policy(params):
    return _meta(
        Policy={
            "PolicySummary": {
                "Id": params["PolicyId"],
                "Name": "first",
                "Description": DESCRIPTION,
            },
            "Content": POLICY_CONTENT,
        }
    )


def _detector(params):
    return _meta(
        CreatedAt="2026-01-01T00:00:00Z",
        FindingPublishingFrequency="SIX_HOURS",
        ServiceRole="arn:synthetic:service-role",
        Status="ENABLED",
        UpdatedAt="2026-01-02T00:00:00Z",
        DataSources={"S3Logs": {"Status": "ENABLED"}},
        Tags={"owner": "kept-detector-tag"},
        Features=[{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
    )


SUBSCRIPTION_OWN = {
    "CustomerAwsId": ACCOUNT,
    "CustSubscriptionId": "sub-own-marker",
    "SnsTopicArn": OWN_TOPIC,
    "Status": "active",
    "Enabled": True,
    "SourceType": "db-instance",
    "SourceIdsList": ["db-instance-marker"],
    "EventCategoriesList": ["availability", "Bad Category"],
}
SUBSCRIPTION_EXTERNAL = {
    "CustSubscriptionId": "sub-external-marker",
    "SnsTopicArn": EXTERNAL_TOPIC,
    "Status": "creating",
    "SourceType": "custom-type",
    "SourceIdsList": [],
    "EventCategoriesList": ["maintenance"],
}

# Scripted replies per (botocore service, operation). A list is consumed one page per call; a
# callable receives the request parameters. Routes not listed are answered with AccessDenied.
SCRIPTS = {
    ("accessanalyzer", "ListAnalyzers"): [
        _meta(
            analyzers=[
                {
                    "arn": "arn:synthetic:analyzer-1",
                    "name": "analyzer-1",
                    "tags": {"owner": "kept-analyzer-tag"},
                }
            ],
            nextToken=TOKEN,
        ),
        _meta(analyzers=[{"arn": "arn:synthetic:analyzer-2", "name": "analyzer-2"}]),
    ],
    ("cloudwatch", "DescribeAlarms"): [
        _meta(
            CompositeAlarms=[{"AlarmName": DESCRIPTION}],
            MetricAlarms=[{"AlarmName": "alarm-1", "AlarmDescription": "kept-alarm-description"}],
            LogAlarms=[{"AlarmName": "log-alarm-marker"}],
            NextToken=TOKEN,
        ),
        _meta(MetricAlarms=[{"AlarmName": "alarm-2", "MetricName": "CPUUtilization"}]),
    ],
    ("logs", "DescribeLogGroups"): [_meta(logGroups=[{"logGroupName": "/synthetic/app"}])],
    ("logs", "DescribeMetricFilters"): [
        _meta(
            metricFilters=[
                {
                    "filterName": "f1",
                    "filterPattern": "kept-filter-pattern",
                    "logGroupName": "/synthetic/app",
                }
            ],
            nextToken=TOKEN,
        ),
        _meta(metricFilters=[{"filterName": "f2", "logGroupName": "/synthetic/app"}]),
    ],
    ("ds", "DescribeDirectories"): [
        _meta(
            DirectoryDescriptions=[
                {"DirectoryId": "d-1", "Name": "corp.example.test", "Description": DESCRIPTION}
            ],
            NextToken=TOKEN,
        ),
        _meta(DirectoryDescriptions=[{"DirectoryId": "d-2", "Description": DESCRIPTION}]),
    ],
    ("ds", "DescribeEventTopics"): [_meta(EventTopics=[])],
    ("ecr", "DescribeRepositories"): [
        _meta(
            repositories=[
                {
                    "repositoryName": "repo-a",
                    "repositoryArn": "arn:synthetic:ecr:repo-a",
                    "registryId": ACCOUNT,
                    "imageTagMutability": "IMMUTABLE",
                    "imageScanningConfiguration": {"scanOnPush": True},
                    "encryptionConfiguration": {"encryptionType": "AES256"},
                }
            ]
        )
    ],
    ("ecr", "DescribeImages"): [
        _meta(
            imageDetails=[
                {
                    "imageDigest": DIGEST,
                    "imagePushedAt": "2026-01-01T00:00:00Z",
                    "imageScanStatus": {"status": "COMPLETE"},
                    "imageTags": ["latest"],
                }
            ]
        )
    ],
    ("ecr", "DescribeImageScanFindings"): [
        _meta(
            imageScanStatus={"status": "COMPLETE", "description": DESCRIPTION},
            imageScanFindings={
                "findingSeverityCounts": {"HIGH": 2},
                "findings": [{"name": "finding-marker", "description": DESCRIPTION}],
            },
            nextToken=TOKEN,
        ),
        _meta(imageScanFindings={"findings": [{"name": "second-page-finding-marker"}]}),
    ],
    ("ecr", "GetLifecyclePolicy"): [
        _meta(registryId=ACCOUNT, repositoryName="repo-a", lifecyclePolicyText=LIFECYCLE_POLICY)
    ],
    ("ecr", "GetRepositoryPolicy"): [
        _meta(registryId=ACCOUNT, repositoryName="repo-a", policyText=REPO_POLICY)
    ],
    ("organizations", "DescribeOrganization"): [
        _meta(Organization={"Id": "o-synthetic", "MasterAccountId": ACCOUNT, "FeatureSet": "ALL"})
    ],
    ("organizations", "ListParents"): [_meta(Parents=[{"Id": "r-root", "Type": "ROOT"}])],
    ("organizations", "ListPoliciesForTarget"): _policies,
    ("organizations", "DescribePolicy"): _describe_policy,
    ("rds", "DescribeEventSubscriptions"): [
        _meta(EventSubscriptionsList=[SUBSCRIPTION_OWN], Marker=TOKEN),
        _meta(EventSubscriptionsList=[SUBSCRIPTION_EXTERNAL]),
    ],
    ("config", "DescribeConfigurationRecorders"): [_meta(ConfigurationRecorders=[])],
    ("config", "DescribeConfigurationRecorderStatus"): [
        _meta(
            ConfigurationRecordersStatus=[
                {
                    "name": "default",
                    "recording": True,
                    "lastStatus": "SUCCESS",
                    "lastErrorMessage": "kept-status",
                }
            ]
        )
    ],
    ("guardduty", "ListDetectors"): [_meta(DetectorIds=["det-1"])],
    ("guardduty", "GetDetector"): _detector,
    ("securityhub", "DescribeHub"): [_meta(HubArn="arn:synthetic:hub", AutoEnableControls=True)],
    ("securityhub", "GetEnabledStandards"): [
        _meta(
            StandardsSubscriptions=[
                {
                    "StandardsSubscriptionArn": "arn:synthetic:std-1",
                    "StandardsInput": {"Key": "kept-input"},
                },
            ],
            NextToken=TOKEN,
        ),
        _meta(StandardsSubscriptions=[{"StandardsSubscriptionArn": "arn:synthetic:std-2"}]),
    ],
    ("inspector2", "BatchGetAccountStatus"): [
        _meta(
            accounts=[{"accountId": ACCOUNT, "state": {"status": "ENABLED"}}],
            failedAccounts=[{"accountId": EXTERNAL_ACCOUNT, "errorMessage": DENIAL_MARKER}],
        )
    ],
    ("sso-admin", "ListInstances"): [
        _meta(
            Instances=[
                {
                    "InstanceArn": "arn:synthetic:instance-1",
                    "IdentityStoreId": "d-synthetic",
                    "Status": "ACTIVE",
                }
            ],
            NextToken=TOKEN,
        ),
        _meta(Instances=[{"InstanceArn": "arn:synthetic:instance-2", "Status": "ACTIVE"}]),
    ],
}

# (collector label, service, operation) -> kept request params and kept page bodies.
ROUTES = {
    ("access-analyzer", "accessanalyzer", "ListAnalyzers"): {
        "params": [{}, {}],
        "kept": [
            {
                "analyzers": [
                    {
                        "arn": "arn:synthetic:analyzer-1",
                        "name": "analyzer-1",
                        "tags": {"owner": "kept-analyzer-tag"},
                    }
                ]
            },
            {"analyzers": [{"arn": "arn:synthetic:analyzer-2", "name": "analyzer-2"}]},
        ],
        "dropped": (TOKEN, REQUEST_ID),
    },
    ("cloudwatch", "cloudwatch", "DescribeAlarms"): {
        "params": [{}, {}],
        "kept": [
            {
                "MetricAlarms": [
                    {"AlarmName": "alarm-1", "AlarmDescription": "kept-alarm-description"}
                ]
            },
            {"MetricAlarms": [{"AlarmName": "alarm-2", "MetricName": "CPUUtilization"}]},
        ],
        "dropped": (DESCRIPTION, "log-alarm-marker", TOKEN, REQUEST_ID),
    },
    ("cloudwatch", "logs", "DescribeMetricFilters"): {
        "params": [{"logGroupName": "/synthetic/app"}, {"logGroupName": "/synthetic/app"}],
        "kept": [
            {
                "metricFilters": [
                    {
                        "filterName": "f1",
                        "filterPattern": "kept-filter-pattern",
                        "logGroupName": "/synthetic/app",
                    }
                ]
            },
            {"metricFilters": [{"filterName": "f2", "logGroupName": "/synthetic/app"}]},
        ],
        "dropped": (TOKEN, REQUEST_ID),
    },
    ("directory_event_topics", "ds", "DescribeDirectories"): {
        "params": [{}, {}],
        "kept": [
            {"DirectoryDescriptions": [{"DirectoryId": "d-1"}]},
            {"DirectoryDescriptions": [{"DirectoryId": "d-2"}]},
        ],
        "dropped": (DESCRIPTION, "corp.example.test", TOKEN, REQUEST_ID),
    },
    ("ecr", "ecr", "DescribeImageScanFindings"): {
        "params": [{"repositoryName": "repo-a", "imageId": {"imageDigest": DIGEST}}],
        "kept": [
            {
                "imageScanStatus": {"status": "COMPLETE"},
                "imageScanFindings": {"findingSeverityCounts": {"HIGH": 2}},
            }
        ],
        "dropped": (DESCRIPTION, "finding-marker", "second-page-finding-marker", TOKEN, REQUEST_ID),
    },
    ("ecr", "ecr", "GetLifecyclePolicy"): {
        "params": [{"repositoryName": "repo-a"}],
        "kept": [{"lifecyclePolicyText": LIFECYCLE_POLICY}],
        "dropped": (REQUEST_ID,),
    },
    ("ecr", "ecr", "GetRepositoryPolicy"): {
        "params": [{"repositoryName": "repo-a"}],
        "kept": [{"policyText": REPO_POLICY}],
        "dropped": (REQUEST_ID,),
    },
    ("organizations", "organizations", "ListPoliciesForTarget"): {
        "params": [
            {"TargetId": ACCOUNT},
            {"TargetId": ACCOUNT},
            {"TargetId": "r-root"},
            {"TargetId": "r-root"},
        ],
        "kept": [
            {"Policies": [{"Id": f"p-{ACCOUNT}-1", "Name": "first"}]},
            {"Policies": [{"Id": f"p-{ACCOUNT}-2", "Name": "second"}]},
            {"Policies": [{"Id": "p-r-root-1", "Name": "first"}]},
            {"Policies": [{"Id": "p-r-root-2", "Name": "second"}]},
        ],
        "dropped": (DESCRIPTION, TOKEN, REQUEST_ID),
    },
    ("organizations", "organizations", "DescribePolicy"): {
        "params": [
            {"PolicyId": f"p-{ACCOUNT}-1"},
            {"PolicyId": f"p-{ACCOUNT}-2"},
            {"PolicyId": "p-r-root-1"},
            {"PolicyId": "p-r-root-2"},
        ],
        "kept": [{"Policy": {"Content": POLICY_CONTENT}}] * 4,
        "dropped": (DESCRIPTION, REQUEST_ID),
    },
    ("rds_event_subscriptions", "rds", "DescribeEventSubscriptions"): {
        "params": [{}, {}],
        "kept": [
            {
                "EventSubscriptionsList": [
                    {
                        "Status": "active",
                        "Enabled": True,
                        "EventCategoriesList": ["availability"],
                        "SourceType": "db-instance",
                        "SourceIdsCount": 1,
                        "TopicToken": topic_token(OWN_TOPIC),
                    }
                ]
            },
            {
                "EventSubscriptionsList": [
                    {
                        "Status": "creating",
                        "EventCategoriesList": ["maintenance"],
                        "SourceIdsCount": 0,
                        "TopicAccountId": EXTERNAL_ACCOUNT,
                    }
                ]
            },
        ],
        "dropped": (
            "own-topic-marker",
            "external-topic-marker",
            "db-instance-marker",
            "sub-own-marker",
            "sub-external-marker",
            "Bad Category",
            "custom-type",
            TOKEN,
            REQUEST_ID,
        ),
    },
    ("security-services", "config", "DescribeConfigurationRecorderStatus"): {
        "params": [{}],
        "kept": [
            {
                "ConfigurationRecordersStatus": [
                    {
                        "name": "default",
                        "recording": True,
                        "lastStatus": "SUCCESS",
                        "lastErrorMessage": "kept-status",
                    }
                ]
            }
        ],
        "dropped": (REQUEST_ID,),
    },
    ("security-services", "guardduty", "GetDetector"): {
        "params": [{"DetectorId": "det-1"}],
        "kept": [
            {
                "CreatedAt": "2026-01-01T00:00:00Z",
                "FindingPublishingFrequency": "SIX_HOURS",
                "ServiceRole": "arn:synthetic:service-role",
                "Status": "ENABLED",
                "UpdatedAt": "2026-01-02T00:00:00Z",
                "DataSources": {"S3Logs": {"Status": "ENABLED"}},
                "Tags": {"owner": "kept-detector-tag"},
                "Features": [{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
            }
        ],
        "dropped": (REQUEST_ID,),
    },
    ("security-services", "inspector2", "BatchGetAccountStatus"): {
        "params": [{}],
        "kept": [{"accounts": [{"accountId": ACCOUNT, "state": {"status": "ENABLED"}}]}],
        "dropped": (DENIAL_MARKER, EXTERNAL_ACCOUNT, REQUEST_ID),
    },
    ("security-services", "securityhub", "GetEnabledStandards"): {
        "params": [{}, {}],
        "kept": [
            {
                "StandardsSubscriptions": [
                    {
                        "StandardsSubscriptionArn": "arn:synthetic:std-1",
                        "StandardsInput": {"Key": "kept-input"},
                    }
                ]
            },
            {"StandardsSubscriptions": [{"StandardsSubscriptionArn": "arn:synthetic:std-2"}]},
        ],
        "dropped": (TOKEN, REQUEST_ID),
    },
    ("sso-admin", "sso-admin", "ListInstances"): {
        "params": [{}, {}],
        "kept": [
            {
                "Instances": [
                    {
                        "InstanceArn": "arn:synthetic:instance-1",
                        "IdentityStoreId": "d-synthetic",
                        "Status": "ACTIVE",
                    }
                ]
            },
            {"Instances": [{"InstanceArn": "arn:synthetic:instance-2", "Status": "ACTIVE"}]},
        ],
        "dropped": (TOKEN, REQUEST_ID),
    },
}


class HookedSession:
    def __init__(self, session, reply):
        self._session = session
        self._reply = reply

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        client = self._session.client(
            service_name, region_name=region_name, config=config, **kwargs
        )
        client.meta.events.register("before-call.*.*", self._reply)
        return client


def _api_params(request):
    # botocore passes the serialized request as `params`; the JSON body carries the API input.
    body = request.get("body") if isinstance(request, dict) else None
    if isinstance(body, bytes):
        body = body.decode()
    return json.loads(body) if isinstance(body, str) and body.startswith("{") else {}


def _script(denied=frozenset()):
    counts = collections.Counter()

    def reply(model, params=None, **_):
        route = (model.service_model.service_name, model.name)
        script = SCRIPTS.get(route)
        if route in denied or script is None:
            denial = {
                "Error": {"Code": "AccessDenied", "Message": DENIAL_MARKER},
                "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": REQUEST_ID},
            }
            return AWSResponse(None, 400, {}, None), denial
        if callable(script):
            body = script(_api_params(params))
        else:
            body = script[min(counts[route], len(script) - 1)]
            counts[route] += 1
        return AWSResponse(None, 200, {}, None), copy.deepcopy(body)

    return reply


def _records(root):
    found = {}
    for path in sorted((root / "raw").rglob("*.json.gz")):
        raw = gzip.decompress(path.read_bytes()).decode()
        record = json.loads(raw)
        key = (record["collector"], record["service"], record["operation"])
        found.setdefault(key, []).append((record, raw))
    return found


def _snapshot(tmp_path, session, collectors, reply):
    ctx = CollectionContext(
        session=HookedSession(session, reply),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    return root


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory):
    session = boto3.Session(
        region_name=REGION, aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    return _snapshot(
        tmp_path_factory.mktemp("services_archive"),
        session,
        [cls() for cls in dict.fromkeys(BY_LABEL.values())],
        _script(),
    )


def test_every_declared_route_is_read_and_recorded(snapshot):
    assert set(ROUTES) <= set(_records(snapshot))


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_kept_members_are_exactly_the_evidence_members(snapshot, route):
    expected = ROUTES[route]
    records = _records(snapshot)[route]
    assert [record["response"] for record, _ in records] == expected["kept"]
    assert [record["params"] for record, _ in records] == expected["params"]
    for record, _ in records:
        assert record["status"] == "success"
        assert record["error"] is None
        assert record["response_metadata"] == {}


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_dropped_members_never_reach_the_route_archive(snapshot, route):
    raw_text = "\n".join(raw for _, raw in _records(snapshot)[route])
    for marker in ROUTES[route]["dropped"]:
        assert marker not in raw_text, marker


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_access_denied_is_archived_as_a_code_only(tmp_path, session, route):
    label, service, operation = route
    root = _snapshot(
        tmp_path,
        session,
        [BY_LABEL[label]()],
        _script(denied={(service, operation)}),
    )
    matching = _records(root)[route]
    assert matching, route
    for record, raw in matching:
        assert record["status"] == "error"
        assert record["response"] is None
        assert record["error"] == {"code": aws_error_code("AccessDenied")}
        assert DENIAL_MARKER not in raw


MALFORMED = {
    ("access-analyzer", "accessanalyzer", "ListAnalyzers"): {"analyzers": "x"},
    ("cloudwatch", "cloudwatch", "DescribeAlarms"): {"MetricAlarms": [None]},
    ("cloudwatch", "logs", "DescribeMetricFilters"): {"metricFilters": 1},
    ("directory_event_topics", "ds", "DescribeDirectories"): {
        "DirectoryDescriptions": [{"DirectoryId": 7}]
    },
    ("ecr", "ecr", "DescribeImageScanFindings"): {"imageScanStatus": "COMPLETE"},
    ("ecr", "ecr", "GetLifecyclePolicy"): "not a mapping",
    ("ecr", "ecr", "GetRepositoryPolicy"): "not a mapping",
    ("organizations", "organizations", "ListPoliciesForTarget"): {"Policies": [{"Name": "x"}]},
    ("organizations", "organizations", "DescribePolicy"): {},
    ("rds_event_subscriptions", "rds", "DescribeEventSubscriptions"): {
        "EventSubscriptionsList": [{"SnsTopicArn": f"arn:aws:sns:eu-west-1:{ACCOUNT}:topic"}]
    },
    ("security-services", "config", "DescribeConfigurationRecorderStatus"): {
        "ConfigurationRecordersStatus": "x"
    },
    ("security-services", "guardduty", "GetDetector"): "not a mapping",
    ("security-services", "inspector2", "BatchGetAccountStatus"): {"accounts": [None]},
    ("security-services", "securityhub", "GetEnabledStandards"): {"StandardsSubscriptions": "x"},
    ("sso-admin", "sso-admin", "ListInstances"): {"Instances": [None]},
}


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_non_mapping_reply_is_partial(route):
    for body in ("not a mapping", ["not", "a", "mapping"]):
        params, out, error, outcome = archive.project_archive(
            *route,
            params={},
            response=body,
            error=None,
            http_status=200,
            region=REGION,
            account_id=ACCOUNT,
        )
        assert (outcome, out, error, params) == ("partial", None, None, {}), route


@pytest.mark.parametrize("route", sorted(MALFORMED))
def test_malformed_reply_is_partial(route):
    params, out, error, outcome = archive.project_archive(
        *route,
        params={},
        response=MALFORMED[route],
        error=None,
        http_status=200,
        region=REGION,
        account_id=ACCOUNT,
    )
    assert (outcome, out, error, params) == ("partial", None, None, {})


@pytest.mark.parametrize(
    ("route", "body", "kept"),
    [
        (("access-analyzer", "accessanalyzer", "ListAnalyzers"), {}, {"analyzers": []}),
        (("cloudwatch", "cloudwatch", "DescribeAlarms"), {}, {"MetricAlarms": []}),
        (
            ("organizations", "organizations", "ListPoliciesForTarget"),
            {},
            {"Policies": []},
        ),
        (("sso-admin", "sso-admin", "ListInstances"), {}, {"Instances": []}),
    ],
)
def test_empty_reply_is_an_empty_listing(route, body, kept):
    params, out, error, outcome = archive.project_archive(
        *route,
        params={},
        response=body,
        error=None,
        http_status=200,
        region=REGION,
        account_id=ACCOUNT,
    )
    assert (outcome, out, error, params) == ("success", kept, None, {})


def test_inline_error_is_archived_as_a_code_only():
    body = {"Error": {"Code": "AccessDenied", "Message": DENIAL_MARKER}}
    params, out, error, outcome = archive.project_archive(
        "sso-admin",
        "sso-admin",
        "ListInstances",
        params={},
        response=body,
        error=None,
        http_status=200,
        region=REGION,
        account_id=ACCOUNT,
    )
    assert (outcome, out, params) == ("error", None, {})
    assert error == {"code": aws_error_code("AccessDenied")}


def test_rds_subscription_topic_token_matches_the_evidence_token():
    own = archive._topic_token(OWN_TOPIC)
    assert own == topic_token(OWN_TOPIC)
