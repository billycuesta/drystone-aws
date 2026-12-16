import json
from zipfile import Path as ZipPath
from zipfile import ZipFile

import pytest
from pydantic import ValidationError

from drystone.mcp.review_focus import evidence_types
from drystone.phases import loader
from drystone.phases.loader import (
    catalog_directory,
    get_item,
    get_phase,
    list_phases,
    validate_catalog_directory,
)
from drystone.phases.models import CatalogError, Phase


def test_phase_one_loads_with_nine_expected_items():
    phase = get_phase("phase-1")
    assert [item.id for item in phase.items] == [f"1.{n}" for n in range(1, 10)]
    assert [item.required for item in phase.items] == [True] * 7 + [False, False]


def test_registry_lists_nine_phases_with_one_through_six_available():
    phases = list_phases()
    assert len(phases) == 9
    assert [phase.id for phase in phases if phase.available] == [
        "phase-1",
        "phase-2",
        "phase-3",
        "phase-4",
        "phase-5",
        "phase-6",
        "phase-7",
        "phase-8",
        "phase-9",
    ]


def test_phase_four_loads_with_expected_items_and_evidence():
    phase = get_phase("phase-4")
    assert phase.title == "IAM and user management"
    assert [item.id for item in phase.items] == [f"4.{n}" for n in range(1, 11)]
    assert [item.required for item in phase.items] == [True] * 8 + [False, False]
    assert all(item.question and item.why_it_matters and item.background for item in phase.items)
    assert [{ref.key for ref in item.evidence} for item in phase.items] == [
        {"iam/credential_report", "iam/account_summary", "iam/mfa_devices"},
        {"iam/authorization_details", "iam/credential_report", "iam/managed_policy_documents"},
        {
            "iam/identity_providers",
            "iam/credential_report",
            "organizations/organization",
            "sso/instances",
        },
        {
            "iam/credential_report",
            "iam/mfa_devices",
            "iam/authorization_details",
            "iam/managed_policy_documents",
        },
        {"iam/password_policy"},
        {"iam/credential_report", "iam/access_key_last_used", "iam/password_policy"},
        {"iam/credential_report", "iam/authorization_details", "iam/managed_policy_documents"},
        {"iam/authorization_details", "iam/identity_providers"},
        {"iam/authorization_details"},
        set(),
    ]
    assert {
        (item.id, ref.key): ref.facts for item in phase.items for ref in item.evidence if ref.facts
    } == {
        ("4.1", "iam/credential_report"): ("drystone.facts.iam.root_account:root_account",),
        ("4.2", "iam/authorization_details"): ("drystone.facts.iam.identities:identities",),
        ("4.3", "iam/identity_providers"): ("drystone.facts.iam.authentication:authentication",),
        ("4.4", "iam/authorization_details"): ("drystone.facts.iam.authentication:authentication",),
        ("4.5", "iam/password_policy"): ("drystone.facts.iam.credentials:credentials",),
        ("4.6", "iam/credential_report"): ("drystone.facts.iam.credentials:credentials",),
        ("4.7", "iam/authorization_details"): ("drystone.facts.iam.identities:identities",),
        ("4.8", "iam/authorization_details"): (
            "drystone.facts.iam.external_access:external_access",
        ),
    }
    assert "up to four hours" in get_item("4.1").background
    assert "member account" in get_item("4.3").background
    assert "outside AWS" in get_item("4.3").background
    assert "400 days" in get_item("4.7").background


@pytest.mark.parametrize(
    ("item_id", "fact"),
    [
        ("4.1", "root_account"),
        ("4.2", "identities"),
        ("4.3", "authentication"),
        ("4.4", "authentication"),
        ("4.5", "credentials"),
        ("4.6", "credentials"),
        ("4.7", "identities"),
        ("4.8", "external_access"),
    ],
)
def test_phase_four_background_names_the_fact_to_use(item_id, fact):
    assert f"Use the {fact} fact" in get_item(item_id).background


@pytest.mark.parametrize(
    ("item_id", "topics"),
    [
        ("4.2", ("uncertain classifications",)),
        ("4.3", ("who administers the identity provider", "whether it requires MFA")),
        ("4.9", ("emergency access procedure",)),
        ("4.10", ("joiners and leavers", "current staff list")),
    ],
)
def test_phase_four_background_suggests_client_questions_without_creating_them(item_id, topics):
    background = get_item(item_id).background
    assert "Suggest asking the client" in background
    suggestion = background.split("Suggest asking the client", 1)[1].split(".", 1)[0]
    assert all(topic in suggestion for topic in topics)
    assert (
        "Do not create a pending client question unless the auditor explicitly asks" in background
    )


@pytest.mark.parametrize("item_id", ["4.4", "4.5", "4.6"])
def test_phase_four_background_requires_both_conditions_to_suggest_not_applicable(item_id):
    background = get_item(item_id).background
    assert "Suggest not applicable only when" in background
    assert (
        "the identities fact confirms there are no IAM users and "
        "the evidence shows all access is federated" in background
    )
    assert "Cite both reasons" in background


def test_phase_four_emergency_identity_names_are_hints_only():
    background = get_item("4.9").background
    assert "Use an auditor or client declaration" in background
    assert "emergency-looking identity names" in background
    assert "as hints only, not proof" in background


def test_unknown_phase_raises_typed_error():
    with pytest.raises(CatalogError):
        get_phase("phase-99")


def test_unavailable_phase_raises_typed_error():
    with pytest.raises(CatalogError):
        get_phase("phase-99")


def test_get_item_returns_item():
    assert get_item("1.1").id == "1.1"


def base_phase():
    return {
        "schema_version": 1,
        "id": "phase-1",
        "number": 1,
        "title": "Inventory",
        "objective": "Objective",
        "milestone": "Milestone",
        "evidence": [],
        "commands": [],
        "items": [
            {
                "id": "1.1",
                "required": True,
                "title": "Title",
                "question": "Question",
                "why_it_matters": "Reason",
            }
        ],
    }


def test_duplicate_item_id_is_rejected():
    data = base_phase()
    data["items"].append(data["items"][0].copy())
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_wrong_item_prefix_is_rejected():
    data = base_phase()
    data["items"][0]["id"] = "2.1"
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_phase_id_number_mismatch_is_rejected():
    data = base_phase()
    data["number"] = 2
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_empty_items_are_rejected():
    data = base_phase()
    data["items"] = []
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


@pytest.mark.parametrize("field", ["title", "question", "why_it_matters"])
def test_empty_required_item_text_is_rejected(field):
    data = base_phase()
    data["items"][0][field] = ""
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_bad_evidence_key_is_rejected():
    data = base_phase()
    data["items"][0]["evidence"] = ["bad"]
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_unknown_context_field_is_rejected():
    data = base_phase()
    data["items"][0]["context_fields"] = ["client.missing"]
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


@pytest.mark.parametrize("command", ["iam list-users", "aws iam create-user"])
def test_non_readonly_command_is_rejected(command):
    data = base_phase()
    data["items"][0]["commands"] = [command]
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_item_id_requires_positive_unpadded_integer():
    data = base_phase()
    data["items"][0]["id"] = "1.01"
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_command_shell_metacharacters_are_rejected():
    data = base_phase()
    data["items"][0]["commands"] = ["aws ec2 describe-instances; rm -rf x"]
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_catalog_filename_must_match_phase_id(tmp_path):
    data = base_phase()
    data["id"] = "phase-2"
    data["number"] = 2
    data["items"][0]["id"] = "2.1"
    (tmp_path / "phase-1.json").write_text(__import__("json").dumps(data))
    with pytest.raises(CatalogError, match="phase-1.json"):
        validate_catalog_directory(tmp_path)


def test_duplicate_phase_id_is_rejected(tmp_path):
    data = base_phase()
    (tmp_path / "phase-1.json").write_text(__import__("json").dumps(data))
    (tmp_path / "phase-2.json").write_text(__import__("json").dumps(data))
    with pytest.raises(CatalogError, match="phase-2.json"):
        validate_catalog_directory(tmp_path)


def test_unknown_feed_shape_is_rejected():
    data = base_phase()
    data["items"][0]["feeds"] = ["bogus"]
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_feed_item_id_requires_positive_unpadded_integer():
    data = base_phase()
    data["items"][0]["feeds"] = ["1.0"]
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_extra_field_is_rejected():
    data = base_phase()
    data["unexpected"] = 1
    with pytest.raises(ValidationError):
        Phase.model_validate(data)


def test_broken_json_error_names_file(tmp_path):
    (tmp_path / "phase-1.json").write_text("{")
    with pytest.raises(CatalogError, match="phase-1.json"):
        validate_catalog_directory(tmp_path)


def test_catalog_directory_comes_from_package_resources():
    assert catalog_directory().name == "catalog"


def test_catalog_loads_from_non_filesystem_traversable(tmp_path, monkeypatch):
    with ZipFile(tmp_path / "catalog.zip", "w") as archive:
        archive.writestr("catalog/phase-1.json", json.dumps(base_phase()))
        archive.writestr(
            "catalog/translations/es.json",
            json.dumps({"phase-1": {"title": "Inventario", "items": {"1.1": "Identidad"}}}),
        )
    with ZipFile(tmp_path / "catalog.zip") as archive:
        monkeypatch.setattr(loader, "catalog_directory", lambda: ZipPath(archive, "catalog/"))
        loader._catalog.cache_clear()
        try:
            assert get_phase("phase-1").items[0].id == "1.1"
            assert loader.get_phase_title("phase-1", "es") == "Inventario"
            assert loader.get_item_title("1.1", "es") == "Identidad"
        finally:
            loader._catalog.cache_clear()


def test_every_packaged_catalog_file_validates():
    validate_catalog_directory(catalog_directory())


def test_every_catalog_evidence_key_is_produced_by_a_collector():
    known = evidence_types()
    missing = [
        (section.id, ref.key)
        for phase in validate_catalog_directory(catalog_directory())
        for section in (phase, *phase.items)
        for ref in section.evidence
        if ref.key not in known
    ]
    assert missing == []


def test_catalog_directory_contains_no_python_files():
    assert not list(catalog_directory().glob("*.py"))


def test_packaged_spanish_titles_cover_phase_one(caplog):
    validate_catalog_directory(catalog_directory())
    assert not caplog.records
    phase = get_phase("phase-1")
    assert loader.get_phase_title(phase.id, "es") == "Inventario"
    assert [loader.get_item_title(item.id, "es") for item in phase.items] == [
        "Identidad y acceso de auditoría",
        "Cuenta y organización",
        "Regiones",
        "Recursos por tipo y región",
        "Mapa de red",
        "Servicios de seguridad activos",
        "Cobertura de la captura",
        "Entornos y responsables",
        "Recursos que merecen atención",
    ]
    assert get_phase(phase.id).title == "Inventory"
    assert get_item("1.1").title != "Identidad y acceso de auditoría"


def test_packaged_spanish_titles_cover_phase_four():
    phase = get_phase("phase-4")
    assert loader.get_phase_title(phase.id, "es") == "IAM y gestión de usuarios"
    assert [loader.get_item_title(item.id, "es") for item in phase.items] == [
        "Usuario root",
        "Inventario de identidades",
        "Cómo entran las personas",
        "Autenticación multifactor",
        "Política de contraseñas",
        "Antigüedad de credenciales",
        "Identidades inactivas",
        "Servicios y terceros",
        "Acceso de emergencia",
        "Ciclo de vida",
    ]


def test_phase_five_catalog_has_nine_required_items():
    phase = get_phase("phase-5")
    assert phase.title == "Permissions"
    assert [(item.id, item.title, item.required) for item in phase.items] == [
        ("5.1", "Administrative permissions", True),
        ("5.2", "Policy assignment", True),
        ("5.3", "Broad permissions", True),
        ("5.4", "Privilege escalation", True),
        ("5.5", "Role trust", True),
        ("5.6", "Cross-account and third-party trust", True),
        ("5.7", "Compute and service roles", True),
        ("5.8", "Permissions limits", True),
        ("5.9", "Security control permissions", True),
        ("5.10", "Data and secret access", True),
    ]
    assert loader.get_phase_title(phase.id, "es") == "Permisos"
    assert loader.get_item_title("5.1", "es") == "Permisos administrativos"
    assert loader.get_item_title("5.1", "en") == "Administrative permissions"
    assert loader.get_item_title("5.2", "es") == "Asignación de políticas"
    assert loader.get_item_title("5.3", "es") == "Permisos amplios"
    assert loader.get_item_title("5.4", "es") == "Escalada de privilegios"
    assert loader.get_item_title("5.5", "es") == "Confianza de rol"
    assert loader.get_item_title("5.6", "es") == "Confianza entre cuentas y con terceros"
    assert loader.get_item_title("5.7", "es") == "Roles de cómputo y servicios"
    assert loader.get_item_title("5.8", "es") == "Límites de permisos"
    assert loader.get_item_title("5.9", "es") == "Permisos sobre controles de seguridad"


@pytest.mark.parametrize("language", ["en", "fr"])
@pytest.mark.parametrize("phase_id", ["phase-1", "phase-4", "phase-5"])
def test_titles_fall_back_to_english_without_a_translation_file(language, phase_id):
    phase = get_phase(phase_id)
    assert loader.get_phase_title(phase.id, language) == phase.title
    for item in phase.items:
        assert loader.get_item_title(item.id, language) == item.title


@pytest.fixture
def resource_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(loader, "catalog_directory", lambda: tmp_path)
    loader._catalog.cache_clear()
    yield tmp_path
    loader._catalog.cache_clear()


def write_spanish_translation(directory, data):
    translations = directory / "translations"
    translations.mkdir()
    (translations / "es.json").write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    ("data", "error"),
    [
        ({"phase-2": {"title": "Exposición"}}, r"es\.json: unknown phase: phase-2"),
        ({"phase-1": {"items": {"1.99": "Otro"}}}, r"es\.json: unknown item: 1\.99"),
    ],
)
def test_unknown_translation_ids_fail_catalog_validation(resource_catalog, data, error):
    (resource_catalog / "phase-1.json").write_text(json.dumps(base_phase()), encoding="utf-8")
    write_spanish_translation(resource_catalog, data)

    with pytest.raises(CatalogError, match=error):
        validate_catalog_directory(resource_catalog)
    with pytest.raises(CatalogError, match=error):
        get_phase("phase-1")


def test_missing_translation_ids_are_reported_and_titles_fall_back(resource_catalog, caplog):
    first = base_phase()
    first["items"].append(dict(first["items"][0], id="1.2", title="Second item"))
    second = base_phase()
    second.update(id="phase-2", number=2, title="Internet exposure")
    second["items"][0].update(id="2.1", title="Third item")
    for phase in (first, second):
        (resource_catalog / f"{phase['id']}.json").write_text(json.dumps(phase), encoding="utf-8")
    write_spanish_translation(resource_catalog, {"phase-1": {"items": {"1.1": "Identidad"}}})

    assert [phase.id for phase in validate_catalog_directory(resource_catalog)] == [
        "phase-1",
        "phase-2",
    ]
    assert "es.json: missing phase titles: phase-1, phase-2" in caplog.text
    assert "missing item titles: 1.2, 2.1" in caplog.text
    assert loader.get_phase_title("phase-1", "es") == "Inventory"
    assert loader.get_phase_title("phase-2", "es") == "Internet exposure"
    assert loader.get_item_title("1.1", "es") == "Identidad"
    assert loader.get_item_title("1.2", "es") == "Second item"
    assert loader.get_item_title("2.1", "es") == "Third item"


def test_phase_six_loads_without_replacing_earlier_phases():
    phase = get_phase("phase-6")
    assert phase.title == "Compute resources"
    assert [item.id for item in phase.items] == [f"6.{n}" for n in range(1, 12)]
    assert [item.required for item in phase.items] == [True] * 9 + [False] * 2
    assert all(item.question and item.why_it_matters for item in phase.items)
    assert {ref.key for ref in phase.items[0].evidence} == {
        "inventory/ec2_instances",
        "inventory/lambda_functions",
        "ecs/tasks",
        "ecs/task_definitions",
        "ec2/launch_templates",
    }
    assert [info.id for info in list_phases() if info.available] == [
        *(f"phase-{n}" for n in range(1, 9)),
        "phase-9",
    ]


def test_phase_six_has_complete_spanish_titles(caplog):
    validate_catalog_directory(catalog_directory())
    assert "missing phase titles" not in caplog.text
    assert "missing item titles" not in caplog.text
    phase = get_phase("phase-6")
    assert loader.get_phase_title(phase.id, "es") == "Recursos de cómputo"
    assert [loader.get_item_title(item.id, "es") for item in phase.items] == [
        "Inventario de cargas de trabajo",
        "Runtimes y versiones",
        "Identidad de cada carga de trabajo",
        "Quién puede cambiar el código",
        "Servicio de metadatos de instancias",
        "Imágenes y parches",
        "Cobertura de escaneo de vulnerabilidades",
        "Vulnerabilidades conocidas",
        "Contenedores y orquestación",
        "Cadena de despliegue",
        "Acceso administrativo a instancias",
    ]


def test_phase_eight_internet_data_catalog_contract():
    item = get_item("8.3")
    assert item.required
    assert {ref.key for ref in item.evidence} >= {
        "iam/authorization_details",
        "inventory/s3_buckets",
        "inventory/dynamodb_tables",
        "inventory/rds_clusters",
        "ec2/network_interfaces",
    }
    assert "access link not modelled" in item.background
    assert "deduced" in item.background
