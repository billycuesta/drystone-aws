"""Prowler-derived privilege-escalation combinations and MFA-aware analysis.

Combination source: Prowler
prowler/providers/aws/services/iam/lib/privilege_escalation.py at commit
27c4113d29c61c817de933ea3d6225d14e657043. Drystone intentionally adds
Condition evaluation and explicit-deny handling; resource scoping remains
action-centric as in Prowler's get_effective_actions analysis.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.conditions import (
    ConditionMode,
    evaluate_condition,
    has_condition,
    is_mfa_only_condition,
)
from drystone.facts.iam.decision import ConditionGate, Decision, DecisionStatus
from drystone.facts.iam.policy import PolicyError, exclusion_deny_note, parse_policy

PRIVILEGE_ESCALATION_COMBINATIONS = {
    "OverPermissiveIAM": {"iam:*"},
    "IAMPut": {"iam:Put*"},
    "CreatePolicyVersion": {"iam:CreatePolicyVersion"},
    "SetDefaultPolicyVersion": {"iam:SetDefaultPolicyVersion"},
    "iam:CreateAccessKey": {"iam:CreateAccessKey"},
    "iam:CreateLoginProfile": {"iam:CreateLoginProfile"},
    "iam:UpdateLoginProfile": {"iam:UpdateLoginProfile"},
    "iam:AttachUserPolicy": {"iam:AttachUserPolicy"},
    "iam:AttachGroupPolicy": {"iam:AttachGroupPolicy"},
    "iam:AttachRolePolicy": {"iam:AttachRolePolicy"},
    "iam:PutGroupPolicy": {"iam:PutGroupPolicy"},
    "iam:PutRolePolicy": {"iam:PutRolePolicy"},
    "iam:PutUserPolicy": {"iam:PutUserPolicy"},
    "iam:AddUserToGroup": {"iam:AddUserToGroup"},
    "iam:UpdateAssumeRolePolicy": {"iam:UpdateAssumeRolePolicy"},
    "CreateAccessKey+DeleteAccessKey": {"iam:CreateAccessKey", "iam:DeleteAccessKey"},
    "AttachUserPolicy+CreateAccessKey": {"iam:AttachUserPolicy", "iam:CreateAccessKey"},
    "PutUserPolicy+CreateAccessKey": {"iam:PutUserPolicy", "iam:CreateAccessKey"},
    "AttachRolePolicy+UpdateAssumeRolePolicy": {
        "iam:AttachRolePolicy",
        "iam:UpdateAssumeRolePolicy",
    },
    "CreatePolicyVersion+UpdateAssumeRolePolicy": {
        "iam:CreatePolicyVersion",
        "iam:UpdateAssumeRolePolicy",
    },
    "PutRolePolicy+UpdateAssumeRolePolicy": {"iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"},
    "AssumeRole+AttachRolePolicy": {"sts:AssumeRole", "iam:AttachRolePolicy"},
    "AssumeRole+PutRolePolicy": {"sts:AssumeRole", "iam:PutRolePolicy"},
    "AssumeRole+UpdateAssumeRolePolicy": {"sts:AssumeRole", "iam:UpdateAssumeRolePolicy"},
    "AssumeRole+CreatePolicyVersion": {"sts:AssumeRole", "iam:CreatePolicyVersion"},
    "PassRole+EC2": {"iam:PassRole", "ec2:RunInstances"},
    "PassRole+EC2SpotInstances": {"iam:PassRole", "ec2:RequestSpotInstances"},
    "EC2ModifyInstanceAttribute": {
        "ec2:ModifyInstanceAttribute",
        "ec2:StopInstances",
        "ec2:StartInstances",
    },
    "EC2ModifyLaunchTemplate": {"ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"},
    "EC2InstanceConnect+SendSSHPublicKey": {
        "ec2-instance-connect:SendSSHPublicKey",
        "ec2:DescribeInstances",
    },
    "PassRole+CreateLambda+Invoke": {
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:InvokeFunction",
    },
    "PassRole+CreateLambda+ExistingDynamo": {
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:CreateEventSourceMapping",
    },
    "PassRole+CreateLambda+NewDynamo": {
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:CreateEventSourceMapping",
        "dynamodb:CreateTable",
        "dynamodb:PutItem",
    },
    "PassRole+CreateLambda+AddPermission": {
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:AddPermission",
    },
    "lambda:UpdateFunctionCode": {"lambda:UpdateFunctionCode"},
    "lambda:UpdateFunctionConfiguration": {"lambda:UpdateFunctionConfiguration"},
    "UpdateFunctionCode+InvokeFunction": {"lambda:UpdateFunctionCode", "lambda:InvokeFunction"},
    "UpdateFunctionCode+AddPermission": {"lambda:UpdateFunctionCode", "lambda:AddPermission"},
    "PassRole+GlueCreateDevEndpoint": {"iam:PassRole", "glue:CreateDevEndpoint"},
    "GlueUpdateDevEndpoint": {"glue:UpdateDevEndpoint"},
    "PassRole+GlueCreateJob+StartJobRun": {"iam:PassRole", "glue:CreateJob", "glue:StartJobRun"},
    "PassRole+GlueCreateJob+CreateTrigger": {
        "iam:PassRole",
        "glue:CreateJob",
        "glue:CreateTrigger",
    },
    "PassRole+GlueUpdateJob+StartJobRun": {"iam:PassRole", "glue:UpdateJob", "glue:StartJobRun"},
    "PassRole+GlueUpdateJob+CreateTrigger": {
        "iam:PassRole",
        "glue:UpdateJob",
        "glue:CreateTrigger",
    },
    "PassRole+CloudFormationCreateStack": {"iam:PassRole", "cloudformation:CreateStack"},
    "CloudFormationUpdateStack": {"cloudformation:UpdateStack"},
    "PassRole+CloudFormationCreateStackSet": {
        "iam:PassRole",
        "cloudformation:CreateStackSet",
        "cloudformation:CreateStackInstances",
    },
    "PassRole+CloudFormationUpdateStackSet": {"iam:PassRole", "cloudformation:UpdateStackSet"},
    "CloudFormationChangeSet": {
        "cloudformation:CreateChangeSet",
        "cloudformation:ExecuteChangeSet",
    },
    "PassRole+DataPipeline": {
        "iam:PassRole",
        "datapipeline:CreatePipeline",
        "datapipeline:PutPipelineDefinition",
        "datapipeline:ActivatePipeline",
    },
    "PassRole+CodeStar": {"iam:PassRole", "codestar:CreateProject"},
    "PassRole+CodeBuildCreateProject+StartBuild": {
        "iam:PassRole",
        "codebuild:CreateProject",
        "codebuild:StartBuild",
    },
    "PassRole+CodeBuildCreateProject+StartBuildBatch": {
        "iam:PassRole",
        "codebuild:CreateProject",
        "codebuild:StartBuildBatch",
    },
    "CodeBuildStartBuild": {"codebuild:StartBuild"},
    "CodeBuildStartBuildBatch": {"codebuild:StartBuildBatch"},
    "PassRole+CreateAutoScaling": {
        "iam:PassRole",
        "autoscaling:CreateAutoScalingGroup",
        "autoscaling:CreateLaunchConfiguration",
    },
    "PassRole+UpdateAutoScaling": {
        "iam:PassRole",
        "autoscaling:UpdateAutoScalingGroup",
        "autoscaling:CreateLaunchConfiguration",
    },
    "PassRole+ECS+RegisterTaskDef+CreateService": {
        "iam:PassRole",
        "ecs:RegisterTaskDefinition",
        "ecs:CreateService",
    },
    "PassRole+ECS+RegisterTaskDef+RunTask": {
        "iam:PassRole",
        "ecs:RegisterTaskDefinition",
        "ecs:RunTask",
    },
    "PassRole+ECS+RegisterTaskDef+StartTask": {
        "iam:PassRole",
        "ecs:RegisterTaskDefinition",
        "ecs:StartTask",
    },
    "PassRole+ECS+StartTask": {
        "iam:PassRole",
        "ecs:StartTask",
        "ecs:RegisterContainerInstance",
        "ecs:DeregisterContainerInstance",
    },
    "PassRole+ECS+RunTask": {"iam:PassRole", "ecs:RunTask"},
    "ECS+ExecuteCommand": {"ecs:ExecuteCommand", "ecs:DescribeTasks"},
    "PassRole+SageMakerCreateNotebookInstance": {
        "iam:PassRole",
        "sagemaker:CreateNotebookInstance",
    },
    "PassRole+SageMakerCreateTrainingJob": {"iam:PassRole", "sagemaker:CreateTrainingJob"},
    "PassRole+SageMakerCreateProcessingJob": {"iam:PassRole", "sagemaker:CreateProcessingJob"},
    "SageMakerCreatePresignedNotebookInstanceUrl": {"sagemaker:CreatePresignedNotebookInstanceUrl"},
    "SageMakerNotebookLifecycleConfig": {
        "sagemaker:CreateNotebookInstanceLifecycleConfig",
        "sagemaker:StopNotebookInstance",
        "sagemaker:UpdateNotebookInstance",
        "sagemaker:StartNotebookInstance",
    },
    "SSMStartSession": {"ssm:StartSession"},
    "SSMSendCommand": {"ssm:SendCommand"},
    "PassRole+AppRunnerCreateService": {"iam:PassRole", "apprunner:CreateService"},
    "AppRunnerUpdateService": {"apprunner:UpdateService"},
    "PassRole+AgentCoreCreateInterpreter+InvokeInterpreter": {
        "iam:PassRole",
        "bedrock-agentcore:CreateCodeInterpreter",
        "bedrock-agentcore:StartCodeInterpreterSession",
        "bedrock-agentcore:InvokeCodeInterpreter",
    },
    "AgentCoreSessionInvoke": {
        "bedrock-agentcore:StartCodeInterpreterSession",
        "bedrock-agentcore:InvokeCodeInterpreter",
    },
    "AgentCoreInvokeRuntimeCommand": {"bedrock-agentcore:InvokeAgentRuntimeCommand"},
    "PassRole+AgentCoreCreateRuntime+InvokeRuntimeCommand": {
        "iam:PassRole",
        "bedrock-agentcore:CreateAgentRuntime",
        "bedrock-agentcore:CreateAgentRuntimeEndpoint",
        "bedrock-agentcore:CreateWorkloadIdentity",
        "bedrock-agentcore:InvokeAgentRuntimeCommand",
    },
    "PassRole+AgentCoreCreateHarness+InvokeRuntimeCommand": {
        "iam:PassRole",
        "bedrock-agentcore:CreateHarness",
        "bedrock-agentcore:CreateAgentRuntime",
        "bedrock-agentcore:CreateAgentRuntimeEndpoint",
        "bedrock-agentcore:CreateWorkloadIdentity",
        "bedrock-agentcore:GetAgentRuntime",
        "bedrock-agentcore:InvokeAgentRuntimeCommand",
    },
    "AgentCoreBrowserSessionConnect": {
        "bedrock-agentcore:StartBrowserSession",
        "bedrock-agentcore:ConnectBrowserAutomationStream",
    },
    "PassRole+AgentCoreCreateBrowser+ConnectBrowser": {
        "iam:PassRole",
        "bedrock-agentcore:CreateBrowser",
        "bedrock-agentcore:StartBrowserSession",
        "bedrock-agentcore:ConnectBrowserAutomationStream",
    },
    "PassRole+BatchRegisterJobDef+SubmitJob": {
        "iam:PassRole",
        "batch:RegisterJobDefinition",
        "batch:SubmitJob",
    },
    "BatchSubmitJob": {"batch:SubmitJob"},
    "PassRole+BraketCreateJob": {"iam:PassRole", "braket:CreateJob"},
    "CodeDeployCreateDeployment": {
        "codedeploy:CreateDeployment",
        "codedeploy:RegisterApplicationRevision",
        "codedeploy:GetDeploymentConfig",
    },
    "PassRole+CognitoSetIdentityPoolRoles": {
        "iam:PassRole",
        "cognito-identity:SetIdentityPoolRoles",
    },
    "PassRole+ECSStartTaskExistingCluster": {"iam:PassRole", "ecs:StartTask"},
    "PassRole+EMRRunJobFlow": {"iam:PassRole", "elasticmapreduce:RunJobFlow"},
    "PassRole+EMRServerlessCreateApp+StartJobRun": {
        "iam:PassRole",
        "emr-serverless:CreateApplication",
        "emr-serverless:StartJobRun",
    },
    "PassRole+GameLiftCreateBuild+CreateFleet": {
        "iam:PassRole",
        "gamelift:CreateBuild",
        "gamelift:CreateFleet",
        "gamelift:RequestUploadCredentials",
    },
    "PassRole+GlueCreateSession+RunStatement": {
        "iam:PassRole",
        "glue:CreateSession",
        "glue:RunStatement",
    },
    "PassRole+ImageBuilderCreateComponent+CreateImage": {
        "iam:PassRole",
        "imagebuilder:CreateComponent",
        "imagebuilder:CreateImageRecipe",
        "imagebuilder:CreateInfrastructureConfiguration",
        "imagebuilder:CreateImage",
    },
    "PassRole+KinesisAnalyticsCreateApp+StartApp": {
        "iam:PassRole",
        "kinesisanalytics:CreateApplication",
        "kinesisanalytics:StartApplication",
    },
    "PassRole+OmicsCreateWorkflow+StartRun": {
        "iam:PassRole",
        "omics:CreateWorkflow",
        "omics:StartRun",
        "s3:GetObject",
    },
    "PassRole+SchedulerCreateSchedule": {"iam:PassRole", "scheduler:CreateSchedule"},
    "PassRole+SSMCreateDocument+StartAutomation": {
        "iam:PassRole",
        "ssm:CreateDocument",
        "ssm:StartAutomationExecution",
    },
    "PassRole+StepFunctionsCreateStateMachine+StartExecution": {
        "iam:PassRole",
        "states:CreateStateMachine",
        "states:StartExecution",
    },
    "StepFunctionsUpdateStateMachine+StartExecution": {
        "states:UpdateStateMachine",
        "states:StartExecution",
    },
    "iam:DeleteUserPermissionsBoundary": {"iam:DeleteUserPermissionsBoundary"},
    "AssumeRole+DeleteRolePermissionsBoundary": {
        "sts:AssumeRole",
        "iam:DeleteRolePermissionsBoundary",
    },
    "SSOCreatePermissionSet+CreateAccountAssignment+AttachManagedPolicy": {
        "sso:CreatePermissionSet",
        "sso:CreateAccountAssignment",
        "sso:AttachManagedPolicyToPermissionSet",
    },
    "sso:AttachManagedPolicyToPermissionSet": {"sso:AttachManagedPolicyToPermissionSet"},
    "sso:PutInlinePolicyToPermissionSet": {"sso:PutInlinePolicyToPermissionSet"},
}


@dataclass(frozen=True, slots=True)
class PrivilegeEscalationReport:
    """Matched combinations split by MFA state, plus unresolved analyses."""

    exploitable_without_mfa: tuple[str, ...] = ()
    only_with_mfa: tuple[str, ...] = ()
    unknown: Mapping[str, str] = field(default_factory=dict)
    gated_by: Mapping[str, tuple[ConditionGate, ...]] = field(default_factory=dict)

    @property
    def matched(self) -> tuple[str, ...]:
        return tuple(sorted(set(self.exploitable_without_mfa) | set(self.only_with_mfa)))


def _parts(pattern: str) -> tuple[str, str] | None:
    if pattern == "*":
        return "*", "*"
    if ":" not in pattern:
        return None
    service, action = pattern.casefold().split(":", 1)
    return service, action


def _covers(grant: str, required: str) -> bool:
    if not isinstance(grant, str) or not isinstance(required, str):
        return False
    if "*" not in required and "?" not in required:
        return action_matches(grant, required)
    if grant in {"*", required}:
        return True
    grant_parts, required_parts = _parts(grant), _parts(required)
    if not grant_parts or not required_parts:
        return False
    grant_service, grant_action = grant_parts
    required_service, required_action = required_parts
    if grant_service not in {"*", required_service}:
        return False
    if grant_action == "*":
        return True
    if grant_action.endswith("*") and not any(char in grant_action[:-1] for char in "*?"):
        return required_action.startswith(grant_action[:-1])
    return False


def _intersects(left: str, right: str) -> bool:
    left_parts, right_parts = _parts(left), _parts(right)
    if not left_parts or not right_parts:
        return True
    if _covers(left, right) or _covers(right, left):
        return True
    left_service, left_action = left_parts
    right_service, right_action = right_parts
    services_intersect = (
        left_service == "*" or right_service == "*" or left_service == right_service
    )
    if not services_intersect:
        return False
    if any(char in left_action + right_action for char in "*?"):
        return True
    return left_action == right_action


def _resource_is_broad(resource: object) -> bool:
    """Return whether a resource pattern is broad enough for escalation analysis."""
    if not isinstance(resource, str):
        return False
    if resource == "*":
        return True
    # Wildcard resource patterns represent a class of resources; concrete ARNs
    # are intentionally excluded from this account-wide escalation heuristic.
    return "*" in resource or "?" in resource


def _resource_scope(statement: Mapping[str, Any]) -> bool | None:
    """Classify whether a statement covers the broad escalation target set.

    Allow statements conservatively accept wildcard or concrete resources. A
    Deny can cancel a combination only with an exact ``Resource: "*"``;
    partial wildcards and NotResource exclusions leave some target available.
    """
    resources = statement.get("Resource")
    if statement.get("Effect") == "Deny":
        if resources is not None:
            return any(resource == "*" for resource in resources)
        if "NotResource" in statement:
            return False
        return None
    if resources is not None:
        return any(_resource_is_broad(resource) for resource in resources)
    if "NotResource" in statement:
        return True
    return None


def _action_matches_statement(statement: Mapping[str, Any], required: str) -> tuple[bool, bool]:
    if "Action" in statement:
        return any(_covers(grant, required) for grant in statement["Action"]), any(
            _intersects(grant, required) for grant in statement["Action"]
        )
    exclusions = statement["NotAction"]
    overlaps = any(_intersects(item, required) for item in exclusions)
    fully_excluded = any(_covers(item, required) for item in exclusions)
    if fully_excluded:
        return False, False
    if overlaps:
        # A wildcard requirement is only partially granted when the
        # complement excludes some candidate actions; do not call it a match.
        return False, True
    return True, True


def _required_pattern_decision(
    policies: tuple[dict[str, Any], ...],
    required: str,
    context: Mapping[str, Any],
    fixed_absent: Iterable[str] = (),
) -> Decision:
    allowed = False
    uncertain_allow = False
    uncertain_deny: list[str] = []
    gates: list[ConditionGate] = []
    for policy in policies:
        for statement in policy["Statement"]:
            may_apply, intersects = _action_matches_statement(statement, required)
            if not intersects:
                continue
            if statement["Effect"] == "Deny" and not may_apply:
                continue
            resource_scope = _resource_scope(statement)
            if resource_scope is None:
                if statement["Effect"] == "Deny":
                    uncertain_deny.append("statement has no Resource or NotResource")
                elif may_apply:
                    uncertain_allow = True
                continue
            if resource_scope is False and statement["Effect"] == "Deny":
                # A narrow Deny cannot prove that an escalation combination is
                # unavailable everywhere the Allow may target.
                continue
            exclusion = exclusion_deny_note(statement)
            if exclusion is not None:
                # REV-IAM-6: an exclusion-list Deny is reported, never applied.
                gates.append(("Deny", "exclusion", exclusion))
                continue
            condition = statement.get("Condition")
            is_mfa_only_deny = (
                statement["Effect"] == "Deny"
                and isinstance(condition, Mapping)
                and is_mfa_only_condition(condition)
            )
            if statement["Effect"] == "Deny" and has_condition(statement) and not is_mfa_only_deny:
                # M6a: only an unconditional Deny can cancel an escalation combination. An
                # empty Condition block is unconditional in AWS terms, so it cancels too.
                gates.append(("Condition", "Deny", repr(condition)))
                continue
            condition = evaluate_condition(
                statement.get("Condition"),
                context,
                mode=ConditionMode.POSTURE,
                fixed_absent=fixed_absent,
            )
            if condition.status is DecisionStatus.NOT_ALLOWED:
                continue
            if condition.is_unknown:
                if statement["Effect"] == "Deny":
                    uncertain_deny.append(condition.reason or "unknown Deny Condition")
                elif may_apply:
                    uncertain_allow = True
                continue
            if statement["Effect"] == "Deny":
                if condition.gated_by:
                    # A Deny behind a non-fixed request condition can be avoided.
                    gates.extend(condition.gated_by)
                    continue
                return Decision(DecisionStatus.DENY)
            if may_apply:
                allowed = True
                gates.extend(condition.gated_by)
    if uncertain_deny:
        return Decision(DecisionStatus.UNKNOWN, "; ".join(uncertain_deny))
    if allowed:
        return Decision(DecisionStatus.ALLOW, gated_by=tuple(dict.fromkeys(gates)))
    if uncertain_allow:
        return Decision(DecisionStatus.UNKNOWN, "an Allow Condition could not be evaluated")
    return Decision(DecisionStatus.NOT_ALLOWED)


def _combination_status(
    policies: tuple[dict[str, Any], ...],
    patterns: set[str],
    context: Mapping[str, Any],
    fixed_absent: Iterable[str] = (),
) -> Decision:
    reasons = []
    gates: list[ConditionGate] = []
    for pattern in sorted(patterns):
        decision = _required_pattern_decision(policies, pattern, context, fixed_absent)
        if decision.status is DecisionStatus.DENY:
            return decision
        if decision.status is DecisionStatus.NOT_ALLOWED:
            return decision
        if decision.is_unknown:
            reasons.append(decision.reason or f"cannot resolve {pattern}")
        gates.extend(decision.gated_by)
    if reasons:
        return Decision(DecisionStatus.UNKNOWN, "; ".join(reasons))
    return Decision(DecisionStatus.ALLOW, gated_by=tuple(dict.fromkeys(gates)))


def find_privilege_escalation(
    policies: Iterable[dict[str, Any] | str], context: Mapping[str, Any] | None = None
) -> PrivilegeEscalationReport:
    """Find Prowler combinations exploitable without MFA or only with MFA.

    Two no-MFA requests are modelled, because AWS distinguishes them: a long-term
    access key call carries neither aws:MultiFactorAuthPresent nor
    aws:MultiFactorAuthAge, and a console session without MFA sends
    aws:MultiFactorAuthPresent=false. A grant reachable in either one counts as
    exploitable without MFA. The MFA request sets the key to true and the age to
    zero so an effective recent-MFA Condition can be evaluated. Unknown
    policies/Conditions are retained in the report instead of being read as clean.
    """
    try:
        documents = tuple(parse_policy(policy) for policy in policies)
    except PolicyError as exc:
        return PrivilegeEscalationReport(unknown={"policy": str(exc)})
    base = dict(context or {})
    no_mfa_absent = {
        key: value
        for key, value in base.items()
        if key.casefold() not in {"aws:multifactorauthage", "aws:multifactorauthpresent"}
    }
    # Neither no-MFA scenario carries an MFA age: AWS reports one only for a
    # session that used MFA, so age comparisons must not be settled against a
    # made-up value (a stale-age Deny would otherwise hide a keyless grant).
    absent_keys = ("aws:MultiFactorAuthPresent", "aws:MultiFactorAuthAge")
    no_mfa_false = dict(no_mfa_absent)
    no_mfa_false["aws:MultiFactorAuthPresent"] = "false"
    with_mfa = dict(base)
    with_mfa["aws:MultiFactorAuthPresent"] = "true"
    with_mfa["aws:MultiFactorAuthAge"] = "0"
    exploitable_without: list[str] = []
    only_with: list[str] = []
    unresolved: dict[str, str] = {}
    gates_by_combo: dict[str, tuple[ConditionGate, ...]] = {}
    for name, required in PRIVILEGE_ESCALATION_COMBINATIONS.items():
        without_absent = _combination_status(documents, required, no_mfa_absent, absent_keys)
        without_false = _combination_status(documents, required, no_mfa_false, absent_keys)
        without = without_absent if without_absent.status is DecisionStatus.ALLOW else without_false
        if without.status is DecisionStatus.ALLOW:
            exploitable_without.append(name)
            combo_gates = list(without.gated_by)
            # One scenario proving the path may leave the other undetermined:
            # annotate it, never drop it.
            other = without_false if without is without_absent else without_absent
            if other.is_unknown and other.reason:
                combo_gates.append(("Unresolved", "no-MFA scenario", other.reason))
            if combo_gates:
                gates_by_combo[name] = tuple(dict.fromkeys(combo_gates))
            continue
        with_decision = _combination_status(documents, required, with_mfa)
        if without.is_unknown:
            unresolved[name] = without.reason or "no-MFA evaluation is unknown"
        elif with_decision.status is DecisionStatus.ALLOW:
            only_with.append(name)
            if with_decision.gated_by:
                gates_by_combo[name] = with_decision.gated_by
        elif with_decision.is_unknown:
            unresolved[name] = with_decision.reason or "MFA evaluation is unknown"
    return PrivilegeEscalationReport(
        exploitable_without_mfa=tuple(sorted(exploitable_without)),
        only_with_mfa=tuple(sorted(only_with)),
        unknown=unresolved,
        gated_by=gates_by_combo,
    )
