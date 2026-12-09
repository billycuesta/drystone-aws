"""Tests for drystone.collect.errors."""

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from drystone.collect.errors import classify_error, error_code, error_message
from drystone.core.evidence import CollectionStatus


def client_error(code: str, message: str = "boom") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, operation_name="ListUsers")


class TestClassifyError:
    @pytest.mark.parametrize(
        "code",
        [
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
            "AuthorizationError",
        ],
    )
    def test_access_denied_codes(self, code):
        assert classify_error(client_error(code)) is CollectionStatus.access_denied

    @pytest.mark.parametrize("code", ["OptInRequired", "SubscriptionRequiredException"])
    def test_service_disabled_codes(self, code):
        assert classify_error(client_error(code)) is CollectionStatus.service_disabled

    def test_extensible_service_disabled_set(self):
        exc = client_error("ResourceNotFoundException")
        assert classify_error(exc) is CollectionStatus.error
        assert (
            classify_error(exc, service_disabled=["ResourceNotFoundException"])
            is CollectionStatus.service_disabled
        )

    @pytest.mark.parametrize(
        "code", ["ThrottlingException", "InternalFailure", "ServiceUnavailable"]
    )
    def test_other_client_errors_are_error(self, code):
        assert classify_error(client_error(code)) is CollectionStatus.error

    def test_non_client_errors_are_error(self):
        exc = EndpointConnectionError(endpoint_url="https://example")
        assert classify_error(exc) is CollectionStatus.error


class TestErrorDetails:
    def test_client_error_code_and_message(self):
        exc = client_error("AccessDenied", message="not allowed")
        assert error_code(exc) == "AccessDenied"
        assert "not allowed" in error_message(exc)

    def test_fallback_code_is_exception_type(self):
        exc = RuntimeError("kaboom")
        assert error_code(exc) == "RuntimeError"
        assert error_message(exc) == "kaboom"

    def test_empty_exception_message_falls_back_to_type_name(self):
        assert error_message(RuntimeError()) == "RuntimeError"

    def test_client_error_without_code_falls_back(self):
        exc = ClientError({"Error": {}}, operation_name="ListUsers")
        assert error_code(exc) == "ClientError"
