"""VPN secret fields are withheld from both evidence and raw API files."""

import gzip
import json

from botocore.stub import Stubber

from drystone.audit.raw import SECRET_FIELD_PLACEHOLDER, RawApiRecorder
from drystone.collect.aws.network_topology import (
    NETWORK_TYPES,
    NetworkTopologyCollector,
    _redact_vpn_connections,
)
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME

REGION = "eu-west-1"
SECRETS = ("xml-vpn-secret", "tunnel-psk-one")


def test_evidence_redaction_only_touches_vpn_secret_fields_in_scope():
    vpn_connection = {
        "VpnConnectionId": "vpn-1",
        "CustomerGatewayConfiguration": "top-level-xml-secret",
        "PreSharedKey": "unrelated-outside-options",
        "Other": {"CustomerGatewayConfiguration": "unrelated-nested-configuration"},
        "Options": {
            "TunnelOptions": [
                {
                    "Nested": {"Tunnel": [{"PreSharedKey": "nested-tunnel-secret"}]},
                    "TunnelInsideCidr": "169.254.10.0/30",
                }
            ]
        },
    }

    redacted = _redact_vpn_connections([vpn_connection])[0]

    assert redacted["CustomerGatewayConfiguration"] == SECRET_FIELD_PLACEHOLDER
    assert (
        redacted["Options"]["TunnelOptions"][0]["Nested"]["Tunnel"][0]["PreSharedKey"]
        == SECRET_FIELD_PLACEHOLDER
    )
    assert redacted["PreSharedKey"] == "unrelated-outside-options"
    assert redacted["Other"]["CustomerGatewayConfiguration"] == "unrelated-nested-configuration"
    assert redacted["VpnConnectionId"] == "vpn-1"
    assert redacted["Options"]["TunnelOptions"][0]["TunnelInsideCidr"] == "169.254.10.0/30"


class StubbedEc2Session:
    """Create a real botocore client per operation and stub every AWS call."""

    def __init__(self, session, vpn_connections):
        self.session = session
        self.vpn_connections = vpn_connections
        self.stubbers = []
        self.client_index = 0

    def client(self, *, service_name, region_name, config):
        key = tuple(NETWORK_TYPES)[self.client_index]
        self.client_index += 1
        operation, result_key, _action = NETWORK_TYPES[key]
        client = self.session.client(
            service_name,
            region_name=region_name,
            config=config,
            endpoint_url="https://ec2.example.test",
        )
        response_records = self.vpn_connections if key == "ec2/vpn_connections" else []
        stubber = Stubber(client)
        stubber.add_response(operation, {result_key: response_records}, {})
        stubber.activate()
        self.stubbers.append(stubber)
        return client


def read_raw_file(path):
    if path.name.endswith(".json.gz"):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            return handle.read()
    return path.read_text(encoding="utf-8")


def test_vpn_secrets_are_withheld_from_evidence_and_raw_files(tmp_path, session):
    vpn_connection = {
        "VpnConnectionId": "vpn-1",
        "VpnGatewayId": "vgw-1",
        "State": "available",
        "CustomerGatewayConfiguration": f"<configuration>{SECRETS[0]}</configuration>",
        "Options": {
            "TunnelOptions": [
                {
                    "PreSharedKey": SECRETS[1],
                    "TunnelInsideCidr": "169.254.10.0/30",
                }
            ]
        },
    }
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="test")
    stubbed_session = StubbedEc2Session(session, [vpn_connection])
    ctx = CollectionContext(
        session=stubbed_session,
        account_id="123456789012",
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
        raw_recorder=recorder,
    )

    entries = list(NetworkTopologyCollector().collect(ctx))
    recorder.write_index()
    for stubber in stubbed_session.stubbers:
        stubber.assert_no_pending_responses()
    vpn_entry = next(entry for entry in entries if entry.key == "ec2/vpn_connections")

    assert vpn_entry.status is CollectionStatus.collected
    assert vpn_entry.data[0]["CustomerGatewayConfiguration"] == SECRET_FIELD_PLACEHOLDER
    assert (
        vpn_entry.data[0]["Options"]["TunnelOptions"][0]["PreSharedKey"] == SECRET_FIELD_PLACEHOLDER
    )
    assert vpn_entry.data[0]["VpnConnectionId"] == "vpn-1"
    assert vpn_entry.data[0]["State"] == "available"
    assert vpn_entry.data[0]["Options"]["TunnelOptions"][0]["TunnelInsideCidr"] == (
        "169.254.10.0/30"
    )

    evidence_text = json.dumps(vpn_entry.model_dump(mode="json"), sort_keys=True)
    raw_files = [path for path in (tmp_path / "raw").rglob("*") if path.is_file()]
    assert raw_files
    raw_texts = [read_raw_file(path) for path in raw_files]
    leaks = {
        "evidence": [secret for secret in SECRETS if secret in evidence_text],
        "raw": [secret for secret in SECRETS if any(secret in text for text in raw_texts)],
    }
    assert not any(leaks.values()), leaks
    assert any(SECRET_FIELD_PLACEHOLDER in text for text in raw_texts)
