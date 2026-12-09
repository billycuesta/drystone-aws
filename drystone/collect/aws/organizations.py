"""Organizations collector: SCPs effectively applied to the audited account.

``organizations/effective_scps`` walks up from the audited account
(``DescribeOrganization`` → ``ListParents`` chain) to the root and collects the
SERVICE_CONTROL_POLICY documents attached to every target in the chain
(``ListPoliciesForTarget`` + ``DescribePolicy``). Policy content is URL-encoded
in the API and stored DECODED.

States:
- ``AWSOrganizationsNotInUseException`` -> a collected no-organization fact.
- ``AccessDenied`` (typical for member accounts without org read rights) ->
  ``access_denied``.
- Any sub-call failure -> whole key error; never a partial SCP chain, because
  a missing parent would silently change which policies "apply".
"""

from collections.abc import Iterable
from typing import Any

from botocore.exceptions import ClientError

from drystone.collect.aws.iam import decode_policy_document
from drystone.collect.base import (
    GLOBAL_REGION,
    CollectionContext,
    Collector,
    MissingResultKey,
    _build_entry,
    _failure_entry,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEY_EFFECTIVE_SCPS = "organizations/effective_scps"
_KEY_ORGANIZATION = "organizations/organization"

# Explicit no-organization error codes represent collected facts, not gaps.
_ORG_NOT_IN_USE = ("AWSOrganizationsNotInUseException",)

# Organization depth bound: account -> up to 5 OUs -> root, with margin.
_MAX_HOPS = 10


def _management_account_id(response: Any) -> str | None:
    """The organization's management account, which SCPs never apply to."""
    organization = response.get("Organization") if isinstance(response, dict) else None
    if not isinstance(organization, dict):
        return None
    value = organization.get("MasterAccountId")
    return value if isinstance(value, str) and value else None


def _string_field(organization: Any, field: str) -> str | None:
    value = organization.get(field) if isinstance(organization, dict) else None
    return value if isinstance(value, str) and value else None


class OrganizationsCollector(Collector):
    service = "organizations"
    scope = "global"
    produces = {
        _KEY_EFFECTIVE_SCPS: (
            "organizations:DescribeOrganization",
            "organizations:ListParents",
            "organizations:ListPoliciesForTarget",
            "organizations:DescribePolicy",
        ),
        _KEY_ORGANIZATION: ("organizations:DescribeOrganization",),
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        client = ctx.client("organizations", GLOBAL_REGION)
        return [self._effective_scps(ctx, client), self._organization(ctx, client)]

    def _organization(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        """The audited account's own organization identity (``o-...``).

        Kept apart from the SCP chain so a failure walking the chain does not
        discard the audited account's organization identity from the evidence.
        """
        api_calls = self.produces[_KEY_ORGANIZATION]
        try:
            response = client.describe_organization()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in _ORG_NOT_IN_USE:
                return _build_entry(
                    ctx,
                    key=_KEY_ORGANIZATION,
                    region=GLOBAL_REGION,
                    status=CollectionStatus.collected,
                    data={"organization_id": None, "management_account_id": None},
                    api_calls=api_calls,
                )
            return _failure_entry(
                ctx,
                key=_KEY_ORGANIZATION,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=_ORG_NOT_IN_USE,
            )
        except Exception as exc:  # noqa: BLE001 - keep identity failure independent
            return _failure_entry(
                ctx,
                key=_KEY_ORGANIZATION,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=_ORG_NOT_IN_USE,
            )
        organization = response.get("Organization") if isinstance(response, dict) else None
        organization_id = _string_field(organization, "Id")
        if organization_id is None:
            return _failure_entry(
                ctx,
                key=_KEY_ORGANIZATION,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=MissingResultKey("DescribeOrganization response lacks Organization.Id"),
                service_disabled=_ORG_NOT_IN_USE,
            )
        return _build_entry(
            ctx,
            key=_KEY_ORGANIZATION,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data={
                "organization_id": organization_id,
                "management_account_id": _string_field(organization, "MasterAccountId"),
            },
            api_calls=api_calls,
        )

    def _effective_scps(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        api_calls = self.produces[_KEY_EFFECTIVE_SCPS]
        try:
            organization = client.describe_organization()
        except Exception as exc:  # noqa: BLE001 - _failure_entry classifies ClientError too
            if (
                isinstance(exc, ClientError)
                and exc.response.get("Error", {}).get("Code") in _ORG_NOT_IN_USE
            ):
                return _build_entry(
                    ctx,
                    key=_KEY_EFFECTIVE_SCPS,
                    region=GLOBAL_REGION,
                    status=CollectionStatus.collected,
                    data={"account_id": ctx.account_id, "management_account_id": None, "chain": []},
                    api_calls=api_calls,
                )
            # service_disabled for "not in use"; everything else classified too.
            return _failure_entry(
                ctx,
                key=_KEY_EFFECTIVE_SCPS,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=_ORG_NOT_IN_USE,
            )

        chain: list[dict[str, Any]] = []
        try:
            target_id = ctx.account_id
            target_type = "ACCOUNT"
            for _hop in range(_MAX_HOPS):
                chain.append(
                    {
                        "TargetId": target_id,
                        "Type": target_type,
                        "Policies": self._policies_for(client, target_id),
                    }
                )
                parents: list[Any] = []
                for page in client.get_paginator("list_parents").paginate(ChildId=target_id):
                    parents.extend(page.get("Parents") or [])
                if not parents:  # defensive: a target without parents ends the chain
                    break
                parent = parents[0]
                target_type = str(parent["Type"])
                target_id = str(parent["Id"])
                if target_type == "ROOT":
                    chain.append(
                        {
                            "TargetId": target_id,
                            "Type": "ROOT",
                            "Policies": self._policies_for(client, target_id),
                        }
                    )
                    break
            else:
                raise RuntimeError(  # noqa: TRY003 - explicit depth guard
                    f"parent chain exceeded {_MAX_HOPS} hops starting at {ctx.account_id}"
                )
        except Exception as exc:  # noqa: BLE001 - never partial chain
            return _failure_entry(
                ctx,
                key=_KEY_EFFECTIVE_SCPS,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=_ORG_NOT_IN_USE,
            )

        return _build_entry(
            ctx,
            key=_KEY_EFFECTIVE_SCPS,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data={
                "account_id": ctx.account_id,
                "management_account_id": _management_account_id(organization),
                "chain": chain,
            },
            api_calls=api_calls,
        )

    def _policies_for(self, client: Any, target_id: str) -> list[dict[str, Any]]:
        """SCP summaries + decoded policy documents for one target."""
        policies: list[dict[str, Any]] = []
        for page in client.get_paginator("list_policies_for_target").paginate(
            TargetId=target_id, Filter="SERVICE_CONTROL_POLICY"
        ):
            for summary in page.get("Policies") or []:
                policy_id = str(summary["Id"])
                detail = client.describe_policy(PolicyId=policy_id)["Policy"]
                content = detail.get("Content")
                policies.append(
                    {
                        "Id": policy_id,
                        "Name": str(summary.get("Name") or detail.get("PolicyName", "")),
                        "Content": decode_policy_document(content, path=policy_id),
                    }
                )
        return policies
