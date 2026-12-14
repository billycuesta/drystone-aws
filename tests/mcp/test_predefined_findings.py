"""Predefined findings exercised at the in-memory MCP phase seam."""

from datetime import timedelta

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import append, read_logbook
from drystone.mcp.server import build_server
from drystone.project.models import FRAMEWORKS, NO_FRAMEWORK
from drystone.project.store import create_project, load_project, save_project
from tests.facts.test_tables import NOW, entry
from tests.mcp.test_confirm import call_text
from tests.mcp.test_reading import (
    AUTH,
    REPORT,
    call_server_tool,
    identity_credentials,
    identity_user,
    save_full_snapshot,
)
from tests.project.test_project_store import make_project

PASSWORD_POLICY = "iam/password_policy"


def policy(**changes):
    return {
        "configured": True,
        "policy": {
            "MinimumPasswordLength": 14,
            "PasswordReusePrevention": 24,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "RequireNumbers": True,
            "RequireSymbols": True,
            "ExpirePasswords": False,
            **changes,
        },
    }


def prepared(
    tmp_path,
    data,
    *,
    language="en",
    status=CollectionStatus.collected,
    framework=NO_FRAMEWORK,
    extra=(),
):
    project = make_project(language=language, framework=framework)
    directory = create_project(project, base=tmp_path)
    entries = (
        []
        if data is None and status is CollectionStatus.collected
        else [entry(PASSWORD_POLICY, "global", data, status)]
    )
    snapshot = save_full_snapshot(directory, project, [*entries, *extra])
    return project.slug, directory, snapshot


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        ({"configured": False}, "No custom password policy is configured"),
        (policy(MinimumPasswordLength=13), "Minimum password length is below 14"),
        (policy(PasswordReusePrevention=23), "Reuse of the last 24 passwords is not prevented"),
        (policy(RequireUppercaseCharacters=False), "Uppercase letters are not required"),
        (policy(RequireLowercaseCharacters=False), "Lowercase letters are not required"),
        (policy(RequireNumbers=False), "Numbers are not required"),
        (policy(RequireSymbols=False), "Symbols are not required"),
        (policy(RequireSymbols=False, MinimumPasswordLength=None), "Symbols are not required"),
    ],
)
def test_phase_start_proposes_each_verified_policy_weakness(tmp_path, data, reason):
    slug, directory, snapshot = prepared(tmp_path, data)
    server = build_server(slug, base=tmp_path)

    assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-4")

    log = read_logbook(directory)
    assert not log.problems
    assert list(log.findings()) == ["H-1"]
    state = log.findings()["H-1"]
    proposal = state.proposal
    assert state.undecided and not state.needs_revalidation
    assert (proposal.origin, proposal.category) == ("engine_proposed", "weak_password_policy")
    assert (proposal.phase_id, proposal.item_id, proposal.severity) == ("phase-4", "4.5", "medium")
    assert proposal.title == "Weak password policy"
    assert reason in proposal.description
    assert "Affected: IAM account password policy" in proposal.description
    assert proposal.citations == (
        SnapshotCitation(snapshot=snapshot, key=PASSWORD_POLICY, region="global"),
    )
    assert check_citation(directory, proposal.citations[0]).status is CollectionStatus.collected
    assert not log.by_type("item_reviewed") and not log.by_type("finding")
    assert load_project(slug, base=tmp_path).active_item is None


def test_omitted_reuse_setting_disables_password_history(tmp_path):
    data = policy()
    del data["policy"]["PasswordReusePrevention"]
    slug, directory, _ = prepared(tmp_path, data)

    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")

    [state] = read_logbook(directory).findings().values()
    assert "Reuse of the last 24 passwords is not prevented" in state.proposal.description


@pytest.mark.parametrize(
    ("data", "status"),
    [
        (policy(), CollectionStatus.collected),
        (policy(ExpirePasswords=True, MaxPasswordAge=1095), CollectionStatus.collected),
        (policy(ExpirePasswords="invalid"), CollectionStatus.collected),
        (None, CollectionStatus.collected),
        (None, CollectionStatus.access_denied),
        (None, CollectionStatus.error),
        ({"configured": "false"}, CollectionStatus.collected),
        ({"configured": False, "policy": {}}, CollectionStatus.collected),
        ({"configured": True, "policy": {}}, CollectionStatus.collected),
        (policy(MinimumPasswordLength=True, RequireSymbols=None), CollectionStatus.collected),
    ],
)
def test_phase_start_does_not_propose_for_clean_or_unknown_policy(tmp_path, data, status):
    slug, directory, _ = prepared(tmp_path, data, status=status)

    assert "Phase started." in call_server_tool(
        build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4"
    )

    assert not read_logbook(directory).findings()


def test_default_password_policy_proposal_names_full_baseline(tmp_path):
    slug, directory, _ = prepared(tmp_path, policy(MinimumPasswordLength=13))
    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")

    [state] = read_logbook(directory).findings().values()
    description = state.proposal.description
    assert "Drystone default baseline" in description
    assert "at least 14 characters" in description
    assert "last 24 passwords" in description
    assert "uppercase and lowercase letters, numbers, and symbols" in description


def test_spanish_proposal_is_grouped_and_not_rewritten_on_start_or_reopen(tmp_path):
    slug, directory, _ = prepared(
        tmp_path, policy(MinimumPasswordLength=12, RequireSymbols=False), language="es"
    )
    server = build_server(slug, base=tmp_path)

    started = call_server_tool(server, "phase_start", phase_id="phase-4")
    assert "Phase started." in started and "Required progress: 0/8" in started
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()
    [initial] = read_logbook(directory).findings().values()
    assert initial.proposal.title == "Política de contraseñas no robusta"
    assert "longitud mínima de la contraseña es inferior a 14" in initial.proposal.description
    assert "No se exigen símbolos" in initial.proposal.description
    assert "Política de contraseñas no robusta" not in started

    async def confirm_close(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    assert "closed" in call_text(server, "phase_close", callback=confirm_close)
    project = load_project(slug, base=tmp_path)
    save_project(slug, project.model_copy(update={"language": "en"}), base=tmp_path)
    reopened = build_server(slug, base=tmp_path)
    assert "phase-4 reopened" in call_server_tool(reopened, "phase_reopen", phase_id="phase-4")
    assert (
        call_server_tool(reopened, "phase_start", phase_id="phase-4").splitlines()[1]
        == "Phase resumed. Active phase: phase-4. Required progress: 0/8."
    )
    assert logbook.read_bytes().startswith(before)
    assert list(read_logbook(directory).findings().values()) == [initial]


DEVICES = "iam/mfa_devices"
KEY_USE = "iam/access_key_last_used"
SUMMARY = "iam/account_summary"
MANAGED = "iam/managed_policy_documents"
MFA = "mfa_not_enforced"
INACTIVITY = "users_that_do_not_sign_in"
ROTATION = "access_keys_not_rotated"
DIRECT = "policies_attached_directly_to_users"


def days_ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def console(name, **fields):
    return identity_credentials(
        name,
        **{
            "password_enabled": "true",
            "password_last_used": "no_information",
            "user_creation_time": days_ago(200),
            **fields,
        },
    )


def authorization(*users, groups=()):
    return {
        "UserDetailList": list(users),
        "GroupDetailList": list(groups),
        "RoleDetailList": [],
        "Policies": [],
    }


def start_with_iam(tmp_path, data, *, language="en", caller="auditor", record_identity=True):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    snapshot = save_full_snapshot(
        directory,
        project,
        [entry(key, "global", value) for key, value in data.items()],
        collected_by=identity_user(caller)["Arn"],
    )
    server = build_server(project.slug, base=tmp_path)
    if record_identity:
        assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-1")
    output = call_server_tool(server, "phase_start", phase_id="phase-4")
    assert "Phase started." in output and "Required progress: 0/8" in output
    return project, directory, server, snapshot, output


def test_groups_remaining_findings_with_localized_masked_prose_and_citations(tmp_path):
    secret = "AKIA" + "Q" * 16
    stale_slot = {
        "access_key_1_active": "true",
        "access_key_1_last_rotated": days_ago(162),
        "access_key_1_last_used_date": days_ago(112),
    }
    rows = [
        console("former-human", password_last_used=days_ago(91)),
        console("former-service", password_enabled="false", **stale_slot),
        console(secret, mfa_active="true"),
        console("auditor", mfa_active="true", **stale_slot),
        console("new-human", mfa_active="true", user_creation_time=days_ago(89)),
        console("exact-boundary", mfa_active="true", password_last_used=days_ago(90)),
        console("<root_account>", **stale_slot),
    ]
    direct = identity_user(
        "former-human",
        AttachedManagedPolicies=[{"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}],
    )
    inline = identity_user("former-service", UserPolicyList=[{"PolicyName": "InlineUserPolicy"}])
    project, directory, _, snapshot, output = start_with_iam(
        tmp_path,
        {
            AUTH: authorization(
                direct, inline, *(identity_user(row["user"]) for row in rows[2:-1])
            ),
            REPORT: rows,
            SUMMARY: {},
            PASSWORD_POLICY: {"configured": False},
        },
        language="es",
    )
    log = read_logbook(directory)
    assert not log.problems and not log.by_type("finding")
    assert list(log.findings()) == [f"H-{n}" for n in range(1, 6)]
    states = {state.proposal.category: state for state in log.findings().values()}
    for category, point, severity, keys, title in (
        (MFA, "4.4", "high", {REPORT, AUTH}, "MFA no obligatorio"),
        (
            INACTIVITY,
            "4.7",
            "medium",
            {AUTH, REPORT, "snapshot/manifest"},
            "Usuarios que no acceden",
        ),
        (ROTATION, "4.6", "medium", {AUTH, REPORT}, "Claves que no rotan"),
        (DIRECT, "4.2", "low", {AUTH}, "Políticas asignadas directamente al usuario"),
    ):
        state = states[category]
        proposal = state.proposal
        assert state.undecided and not state.needs_revalidation
        assert (proposal.origin, proposal.phase_id, proposal.item_id, proposal.severity) == (
            "engine_proposed",
            "phase-4",
            point,
            severity,
        )
        assert proposal.title == title and title not in output
        assert set(proposal.citations) == {
            SnapshotCitation(snapshot=snapshot, key=key, region="global") for key in keys
        }
        assert all(
            check_citation(directory, cite).status is CollectionStatus.collected
            for cite in proposal.citations
        )
        assert "<root_account>" not in proposal.description and secret not in proposal.description
    inactive = states[INACTIVITY].proposal.description
    assert "former-human" in inactive and "91 días" in inactive
    assert "former-service" in inactive and "112 días" in inactive
    assert "sin uso registrado" in inactive
    assert all(name not in inactive for name in ["auditor", "new-human", "exact-boundary"])
    rotated = states[ROTATION].proposal.description
    assert "auditor" in rotated and "former-service" in rotated and "162 días" in rotated
    assert "cobertura" in states[MFA].proposal.description
    assert "former-human" in states[DIRECT].proposal.description
    assert "former-service" in states[DIRECT].proposal.description
    reopened = build_server(project.slug, base=tmp_path)
    assert (
        call_server_tool(reopened, "phase_start", phase_id="phase-4").splitlines()[1]
        == "Fase reanudada. Fase activa: phase-4. Progreso obligatorio: 0/8."
    )
    assert read_logbook(directory).entries == log.entries


@pytest.mark.parametrize("policy_case", ["matching", "none", "missing", "managed"])
def test_mfa_proposal_describes_policy_evidence_without_claiming_effective_enforcement(
    tmp_path, policy_case
):
    deny = {
        "Effect": "Deny",
        "Action": "*",
        "Resource": "*",
        "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
    }
    managed = "arn:aws:iam::aws:policy/SyntheticMFARequirement"
    group = {"GroupName": "mfa-required"}
    data = {REPORT: [console("operator")], DEVICES: {"by_user": {"operator": []}}}
    if policy_case == "matching":
        group["GroupPolicyList"] = [
            {"PolicyName": "RequireMFA", "PolicyDocument": {"Statement": deny}}
        ]
    elif policy_case == "managed":
        group["AttachedManagedPolicies"] = [{"PolicyArn": managed}]
        data[MANAGED] = [{"Arn": managed, "Document": {"Statement": deny}}]
    if policy_case != "missing":
        data[AUTH] = authorization(
            identity_user("operator", GroupList=["mfa-required"]), groups=[group]
        )
    _, directory, _, _, _ = start_with_iam(tmp_path, data, record_identity=False)
    [state] = read_logbook(directory).findings().values()
    assert state.proposal.category == MFA and "operator" in state.proposal.description
    assert "does not establish effective enforcement" in state.proposal.description
    assert {
        "matching": "MFA-conditioned Deny found",
        "managed": "MFA-conditioned Deny found",
        "none": "No MFA-conditioned Deny found",
        "missing": "MFA policy coverage is incomplete",
    }[policy_case] in state.proposal.description
    assert {cite.key for cite in state.proposal.citations} == set(data)


def test_unknown_or_ineligible_observations_do_not_propose_findings(tmp_path):
    rows = [
        console("conflict", password_last_used="N/A"),
        console(
            "missing-flags", mfa_active=None, password_last_used=None, access_key_1_active=None
        ),
        console("wrong-arn", mfa_active="true", arn=identity_user("different-name")["Arn"]),
        console("no-creation", mfa_active="true", user_creation_time=None),
        console(
            "bad-date",
            mfa_active="true",
            password_last_used=days_ago(-1),
            access_key_1_active="true",
            access_key_1_last_rotated=days_ago(-1),
        ),
        console(
            "before-creation",
            mfa_active="true",
            user_creation_time=days_ago(150),
            password_last_used=days_ago(151),
        ),
        console("inactive-key", password_enabled="false", access_key_1_last_rotated=days_ago(154)),
        console(
            "exact-rotation",
            password_enabled="false",
            access_key_1_active="true",
            access_key_1_last_rotated=days_ago(90),
            access_key_1_last_used_date=days_ago(1),
        ),
        console("duplicate"),
        console("duplicate"),
        console(
            "<root_account>", access_key_1_active="true", access_key_1_last_rotated=days_ago(190)
        ),
    ]
    _, directory, _, _, _ = start_with_iam(
        tmp_path,
        {
            REPORT: rows,
            DEVICES: {"by_user": {"conflict": [{"SerialNumber": "known-device"}]}},
            AUTH: authorization(
                *(identity_user(name) for name in sorted({row["user"] for row in rows[:-1]})),
                identity_user("group-only", GroupList=["team"]),
                identity_user(
                    "unknown-attachments", AttachedManagedPolicies=[{}], UserPolicyList=None
                ),
                groups=[
                    {
                        "GroupName": "team",
                        "AttachedManagedPolicies": [
                            {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
                        ],
                    }
                ],
            ),
            SUMMARY: {},
        },
    )
    assert not read_logbook(directory).findings()


@pytest.mark.parametrize("record_identity", [False, True])
def test_eligible_no_use_is_distinct_from_missing_context_and_uses_ninety_day_creation_boundary(
    tmp_path, record_identity
):
    rows = [
        console("unused-console", mfa_active="true", user_creation_time=days_ago(90)),
        console(
            "unused-key",
            password_enabled="false",
            access_key_1_active="true",
            access_key_1_last_rotated=days_ago(90),
        ),
        console(
            "unknown-key",
            password_enabled="false",
            access_key_1_active="true",
            access_key_1_last_rotated=days_ago(90),
            access_key_1_last_used_date=None,
        ),
        console("auditor", mfa_active="true"),
    ]
    _, directory, _, _, _ = start_with_iam(
        tmp_path,
        {
            REPORT: rows,
            AUTH: authorization(*(identity_user(row["user"]) for row in rows)),
            SUMMARY: {},
        },
        record_identity=record_identity,
    )
    findings = read_logbook(directory).findings()
    if record_identity:
        [state] = findings.values()
        assert state.proposal.category == INACTIVITY
        description = state.proposal.description
        assert "unused-console" in description and "unused-key" in description
        assert description.count("no recorded use") == 2
        assert "unknown-key" not in description and "auditor" not in description
    else:
        assert not findings


def test_rotation_can_cite_listed_keys_without_printing_credential_identifiers(tmp_path):
    secret = "AKIA" + "R" * 16
    keys = [
        {"UserName": name, "AccessKeyId": identifier, "Status": status, "CreateDate": days_ago(age)}
        for name, identifier, status, age in [
            ("listed-stale", secret, "Active", 91),
            ("listed-inactive", "inactive-id", "Inactive", 200),
            ("listed-new", "fresh-id", "Active", 90),
            ("listed-unknown", "unknown-id", "Unknown", 200),
            ("<root_account>", "root-id", "Active", 200),
        ]
    ]
    _, directory, _, _, _ = start_with_iam(tmp_path, {KEY_USE: keys}, record_identity=False)
    [state] = read_logbook(directory).findings().values()
    assert state.proposal.category == ROTATION
    assert {citation.key for citation in state.proposal.citations} == {KEY_USE}
    description = state.proposal.description
    assert "listed-stale" in description and "91 days" in description
    assert all(row["AccessKeyId"] not in description for row in keys)
    assert all(row["UserName"] not in description for row in keys[1:])


def test_conflicting_saved_credential_observations_are_unknown(tmp_path):
    rows = [
        console(
            "different-path",
            arn=identity_user("different-path")["Arn"].replace("user/", "user/old/"),
        ),
        console("different-creation", mfa_active="true"),
        console(
            "different-keys",
            password_enabled="false",
            access_key_1_active="true",
            access_key_1_last_rotated=days_ago(160),
        ),
    ]
    _, directory, _, _, _ = start_with_iam(
        tmp_path,
        {
            AUTH: authorization(
                identity_user("different-path"),
                identity_user("different-creation", CreateDate=days_ago(10)),
                identity_user("different-keys"),
            ),
            REPORT: rows,
            KEY_USE: [
                {
                    "UserName": "different-keys",
                    "AccessKeyId": "test-key-id",
                    "Status": "Inactive",
                    "CreateDate": days_ago(160),
                },
            ],
            SUMMARY: {},
        },
    )
    assert not read_logbook(directory).findings()


PCI = FRAMEWORKS[0]


def pci_policy(**changes):
    return policy(
        **{
            "MinimumPasswordLength": 12,
            "PasswordReusePrevention": 4,
            "ExpirePasswords": True,
            "MaxPasswordAge": 90,
            **changes,
        }
    )


@pytest.mark.parametrize(
    "changes",
    [
        {},  # The policy from the live false positive.
        {"RequireUppercaseCharacters": False, "RequireSymbols": False},
        {"RequireLowercaseCharacters": False, "RequireSymbols": False},
        {"RequireUppercaseCharacters": False, "RequireLowercaseCharacters": None},
    ],
)
def test_pci_password_policy_does_not_apply_default_thresholds(tmp_path, changes):
    slug, directory, _ = prepared(tmp_path, pci_policy(**changes), framework=PCI)
    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")
    assert not read_logbook(directory).findings()


def test_pci_password_policy_names_localized_requirements_and_thresholds(tmp_path):
    slug, directory, _ = prepared(
        tmp_path,
        pci_policy(MinimumPasswordLength=11, PasswordReusePrevention=3),
        framework=PCI,
        language="es",
    )
    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")

    [state] = read_logbook(directory).findings().values()
    description = state.proposal.description
    assert state.proposal.title == "Política de contraseñas no robusta"
    for text in (PCI, "8.3.6", "8.3.7", "8.3.9", "inferior a 12", "últimas 4", "90 días"):
        assert text in description
    assert "letras y números" in description


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"RequireNumbers": False}, "Numbers are not required"),
        (
            {"RequireUppercaseCharacters": False, "RequireLowercaseCharacters": False},
            "Letters are not required",
        ),
    ],
)
def test_pci_requires_both_letters_and_numbers(tmp_path, changes, reason):
    slug, directory, _ = prepared(tmp_path, pci_policy(**changes), framework=PCI)
    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")
    [state] = read_logbook(directory).findings().values()
    assert reason in state.proposal.description


@pytest.mark.parametrize(
    ("changes", "mfa", "weak"),
    [
        ({}, "false", False),
        ({"MaxPasswordAge": 91}, "false", True),
        ({"ExpirePasswords": False, "MaxPasswordAge": 0}, "false", True),
        ({"ExpirePasswords": False}, "false", True),
        ({"ExpirePasswords": False, "MaxPasswordAge": 91}, "false", False),
        ({"MaxPasswordAge": None}, "false", False),
        ({"MaxPasswordAge": 91}, "true", False),
        ({"MaxPasswordAge": 91}, "unknown", False),
        ({"MaxPasswordAge": 91}, None, False),
    ],
)
def test_pci_expiry_compares_readable_policy_for_password_only_users(tmp_path, changes, mfa, weak):
    extra = () if mfa is None else (entry(REPORT, "global", [console("operator", mfa_active=mfa)]),)
    data = pci_policy(**changes)
    if changes == {"ExpirePasswords": False}:
        del data["policy"]["MaxPasswordAge"]
    slug, directory, _ = prepared(tmp_path, data, framework=PCI, extra=extra)
    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")

    findings = [
        state
        for state in read_logbook(directory).findings().values()
        if state.proposal.category == "weak_password_policy"
    ]
    if weak:
        [state] = findings
        assert "Password expiry is disabled or exceeds 90 days" in state.proposal.description
        assert {cite.key for cite in state.proposal.citations} == {PASSWORD_POLICY, REPORT}
    else:
        assert not findings


def test_pci_expiry_does_not_infer_only_factor_from_conflicting_mfa_evidence(tmp_path):
    extra = (
        entry(REPORT, "global", [console("operator", mfa_active="false")]),
        entry(DEVICES, "global", {"by_user": {"operator": [{"SerialNumber": "device"}]}}),
    )
    slug, directory, _ = prepared(
        tmp_path, pci_policy(MaxPasswordAge=91), framework=PCI, extra=extra
    )
    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")
    assert all(
        state.proposal.category != "weak_password_policy"
        for state in read_logbook(directory).findings().values()
    )


def test_unknown_framework_skips_password_policy_and_names_missing_baseline(tmp_path, caplog):
    slug, directory, _ = prepared(
        tmp_path, policy(MinimumPasswordLength=11), framework="Unmapped framework", language="es"
    )
    call_server_tool(build_server(slug, base=tmp_path), "phase_start", phase_id="phase-4")

    assert not read_logbook(directory).findings()
    assert "No hay una línea base de contraseñas definida para Unmapped framework" in caplog.text


@pytest.mark.parametrize("disposition", ["accepted", "discarded"])
def test_framework_change_does_not_rewrite_decided_proposal(tmp_path, disposition):
    slug, directory, _ = prepared(tmp_path, policy(MinimumPasswordLength=11))
    server = build_server(slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id="phase-4")
    [finding_id] = read_logbook(directory).findings()
    if disposition == "accepted":

        async def accept(ctx, params):
            return ElicitResult(action="accept", content={})

        result = call_text(server, "finding_accept", {"finding_id": finding_id}, callback=accept)
        assert "accepted" in result
    else:
        append(
            directory,
            {
                "type": "finding_discarded",
                "finding_id": finding_id,
                "reason": "Auditor discarded the proposal",
                "source_turn_id": "test-discard",
            },
        )
    state = read_logbook(directory).findings()[finding_id]
    assert (state.accepted is not None, state.discard is not None) == (
        disposition == "accepted",
        disposition == "discarded",
    )
    before = (directory / "logbook.jsonl").read_bytes()
    project = load_project(slug, base=tmp_path)
    save_project(slug, project.model_copy(update={"framework": PCI}), base=tmp_path)

    restarted = build_server(slug, base=tmp_path)
    assert call_server_tool(restarted, "phase_start", phase_id="phase-4").splitlines()[1] == (
        "Phase resumed. Active phase: phase-4. Required progress: "
        f"{1 if disposition == 'accepted' else 0}/8."
    )
    assert (directory / "logbook.jsonl").read_bytes() == before
