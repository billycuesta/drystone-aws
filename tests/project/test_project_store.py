import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from drystone.ai.config import RESPONSE_STYLES, AIConfig, save_config
from drystone.project import models, store
from drystone.project.models import ContextModel, completeness, slugify
from drystone.project.store import (
    ProjectError,
    ProjectModel,
    create_project,
    list_projects,
    load_context,
    load_project,
    mark_opened,
    project_dir,
    projects_dir,
    save_context,
    save_project,
    save_regions,
)


def test_project_dir_returns_existing_project_and_rejects_bad_slug(tmp_path):
    directory = create_project(make_project(), base=tmp_path / "projects")

    assert project_dir("acme", base=tmp_path / "projects") == directory
    for slug in ("../escape", "nested/project", ".."):
        with pytest.raises(ProjectError, match="invalid project slug"):
            project_dir(slug, base=tmp_path / "projects")


def make_project(slug="acme", **overrides):
    values = {
        "slug": slug,
        "name": "Acme",
        "account_id": "123456789012",
        "partition": "aws",
        "profile": "audit",
        "regions": ("us-east-1",),
        "framework": "none",
        "style": None,
        "created_at": datetime(2025, 1, 1, tzinfo=UTC),
        "last_opened_at": datetime(2025, 1, 1, tzinfo=UTC),
    }
    return ProjectModel(**(values | overrides))


def test_projects_dir_uses_xdg_data_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert projects_dir() == tmp_path / "drystone/projects"


def test_projects_dir_falls_back_when_xdg_is_unset(monkeypatch, tmp_path):
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert projects_dir() == tmp_path / ".local/share/drystone/projects"


def test_projects_dir_falls_back_when_xdg_is_empty(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", "")
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert projects_dir() == tmp_path / ".local/share/drystone/projects"


def test_projects_dir_ignores_relative_xdg_path(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", "relative/data")
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert projects_dir() == tmp_path / ".local/share/drystone/projects"


def test_slugify_folds_accents_and_rejects_empty_slug():
    assert slugify("Crème & Brûlée!") == "creme-brulee"
    with pytest.raises(ValueError, match="non-empty"):
        slugify("東京")


def test_project_model_rejects_invalid_account_and_accepts_empty_regions():
    with pytest.raises(ValidationError):
        make_project(account_id="123")
    assert make_project(regions=()).regions == ()


@pytest.mark.parametrize("style", [None, *RESPONSE_STYLES])
def test_project_model_accepts_supported_styles(style):
    assert make_project(style=style).style == style


@pytest.mark.parametrize(
    ("language", "saved_language", "expected"),
    [
        ("es", "en", "es"),
        ("en", "es", "en"),
        (None, "es", "es"),
        (None, "fr", "en"),
        (None, None, "en"),
    ],
)
def test_project_language_roundtrips_or_resolves_for_legacy_projects(
    tmp_path, monkeypatch, language, saved_language, expected
):
    monkeypatch.setenv("LC_ALL", "es_ES.UTF-8")
    if saved_language is not None:
        save_config(AIConfig(language=saved_language))
    directory = create_project(make_project(language=language), base=tmp_path)
    if language is None:
        path = directory / "project.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload.pop("language", None)
        path.write_text(json.dumps(payload), encoding="utf-8")

    loaded = load_project("acme", base=tmp_path)

    assert loaded.language == language
    assert models.resolve_project_language(loaded.language) == expected


def test_project_model_rejects_unsupported_language():
    with pytest.raises(ValidationError, match="Input should be 'en' or 'es'"):
        make_project(language="fr")


def test_save_regions_persists_confirmed_region_list(tmp_path):
    root = tmp_path / "projects"
    create_project(make_project(regions=()), base=root)
    saved = save_regions("acme", ["us-east-1", "us-west-2"], base=root)
    assert saved.regions == ("us-east-1", "us-west-2")
    assert load_project("acme", base=root).regions == saved.regions


def test_project_model_roundtrips_optional_profile_without_access(tmp_path):
    project = make_project(profile=None, access=None)
    create_project(project, base=tmp_path / "projects")
    assert load_project("acme", base=tmp_path / "projects") == project


def test_legacy_access_field_is_ignored_and_excluded_after_save(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    path = directory / "project.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["access"] = {"policies": [{"name": "ReadOnly"}]}
    path.write_text(json.dumps(payload), encoding="utf-8")

    legacy = load_project("acme", base=root)

    assert legacy.access is None
    assert "access" not in legacy.model_dump()
    save_project("acme", legacy, base=root)
    assert "access" not in json.loads(path.read_text(encoding="utf-8"))


def test_project_model_roundtrips_active_phase(tmp_path):
    root = tmp_path / "projects"
    create_project(make_project(active_phase="phase-2"), base=root)
    assert load_project("acme", base=root).active_phase == "phase-2"


def test_project_model_roundtrips_old_file_without_active_phase(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    path = directory / "project.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload.pop("active_phase", None)
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert load_project("acme", base=root).active_phase is None


def test_project_model_rejects_invalid_active_phase():
    with pytest.raises(ValidationError):
        make_project(active_phase="phase-10")


def test_project_model_rejects_unsupported_style():
    with pytest.raises(ValidationError):
        make_project(style="unknown")


def test_project_model_requires_nonblank_explicit_framework():
    with pytest.raises(ValidationError):
        make_project(framework="")
    with pytest.raises(ValidationError):
        make_project(framework="  ")
    assert make_project(framework="none").framework == "none"


def test_project_model_forbids_extra_fields():
    with pytest.raises(ValidationError):
        ProjectModel.model_validate(make_project().model_dump() | {"unexpected": True})


def test_create_project_sets_private_modes_and_roundtrips(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    assert directory.stat().st_mode & 0o777 == 0o700
    assert root.stat().st_mode & 0o777 == 0o700
    assert (directory / "project.json").stat().st_mode & 0o777 == 0o600
    assert (directory / "context.json").stat().st_mode & 0o777 == 0o600
    assert load_project("acme", base=root).slug == "acme"
    assert load_context("acme", base=root) == ContextModel()


def test_create_project_rolls_back_if_second_write_fails(tmp_path, monkeypatch):
    root = tmp_path / "projects"
    original_write = store._write

    def fail_context_write(path, payload):
        if path.name == "context.json":
            raise OSError("context write failed")
        original_write(path, payload)

    monkeypatch.setattr(store, "_write", fail_context_write)
    with pytest.raises(ProjectError, match="context write failed"):
        create_project(make_project(), base=root)
    assert not (root / "acme").exists()


def test_create_project_rolls_back_partial_first_write(tmp_path, monkeypatch):
    root = tmp_path / "projects"
    original_write = store._write

    def fail_after_project_write(path, payload):
        original_write(path, payload)
        if path.name == "project.json":
            raise OSError("project write failed")

    monkeypatch.setattr(store, "_write", fail_after_project_write)
    with pytest.raises(ProjectError, match="project write failed"):
        create_project(make_project(), base=root)
    assert not (root / "acme").exists()


def test_create_project_refuses_duplicate_slug(tmp_path):
    root = tmp_path / "projects"
    create_project(make_project(), base=root)
    with pytest.raises(ProjectError, match="already exists"):
        create_project(make_project(), base=root)


def test_list_projects_ignores_directory_without_project_file(tmp_path):
    root = tmp_path / "projects"
    root.mkdir()
    (root / "unfinished").mkdir()
    assert list_projects(base=root).projects == ()
    assert list_projects(base=root).invalid == ()


def test_list_projects_returns_invalid_project_file_slug(tmp_path):
    root = tmp_path / "projects"
    invalid = root / "broken"
    invalid.mkdir(parents=True)
    (invalid / "project.json").write_text("not json", encoding="utf-8")
    assert list_projects(base=root).invalid == ("broken",)


def test_load_project_rejects_stored_slug_different_from_directory(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    copy = root / "acme-copy"
    copy.mkdir()
    (copy / "project.json").write_bytes((directory / "project.json").read_bytes())

    with pytest.raises(ProjectError, match="slug does not match"):
        load_project("acme-copy", base=root)
    result = list_projects(base=root)
    assert [project.slug for project in result.projects] == ["acme"]
    assert result.invalid == ("acme-copy",)


def test_load_project_rejects_path_like_slugs(tmp_path):
    root = tmp_path / "projects"
    root.mkdir()
    for slug in ("../x", "nested/project", ".."):
        with pytest.raises(ProjectError, match="invalid project slug"):
            load_project(slug, base=root)


def test_save_project_rejects_slug_mismatch(tmp_path):
    with pytest.raises(ProjectError, match="does not match"):
        save_project("different", make_project("acme"), base=tmp_path / "projects")


def test_load_project_refuses_symlinked_project_file(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    (directory / "project.json").unlink()
    outside = tmp_path / "project.json"
    outside.write_text(make_project().model_dump_json(), encoding="utf-8")
    (directory / "project.json").symlink_to(outside)
    with pytest.raises(ProjectError, match="symlink"):
        load_project("acme", base=root)


def test_load_context_refuses_symlinked_context_file(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    (directory / "context.json").unlink()
    outside = tmp_path / "context.json"
    outside.write_text(ContextModel().model_dump_json(), encoding="utf-8")
    (directory / "context.json").symlink_to(outside)
    with pytest.raises(ProjectError, match="symlink"):
        load_context("acme", base=root)


def test_save_context_refuses_symlinked_context_file(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    (directory / "context.json").unlink()
    outside = tmp_path / "context.json"
    outside.write_text("{}", encoding="utf-8")
    (directory / "context.json").symlink_to(outside)
    with pytest.raises(ProjectError, match="symlink"):
        save_context("acme", ContextModel(), base=root)


def test_completeness_counts_empty_values_as_unfilled():
    context = ContextModel(client={"name": "Acme", "sector": "", "business_description": None})
    assert completeness(context)["client"] == (1, 3)
    assert completeness(context)["contacts"] == (0, 1)


def test_context_roundtrips(tmp_path):
    root = tmp_path / "projects"
    create_project(make_project(), base=root)
    context = ContextModel(client={"name": "Acme"}, contacts=[])
    save_context("acme", context, base=root)
    assert load_context("acme", base=root) == context


def test_load_context_rejects_invalid_json(tmp_path):
    root = tmp_path / "projects"
    directory = create_project(make_project(), base=root)
    (directory / "context.json").write_text("{", encoding="utf-8")
    with pytest.raises(ProjectError, match="Invalid project file"):
        load_context("acme", base=root)


def test_list_projects_excludes_symlinked_project_directories(tmp_path):
    root = tmp_path / "projects"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "project.json").write_text("{}", encoding="utf-8")
    (root / "linked").symlink_to(outside, target_is_directory=True)
    result = list_projects(base=root)
    assert all(project.slug != "linked" for project in result.projects)
    assert "linked" not in result.invalid


def test_mark_opened_persists_and_projects_sort_newest_first(tmp_path):
    root = tmp_path / "projects"
    create_project(make_project("first"), base=root)
    create_project(make_project("second"), base=root)
    timestamp = datetime(2030, 1, 1, tzinfo=UTC)
    mark_opened("first", base=root, at=timestamp)
    assert load_project("first", base=root).last_opened_at == timestamp
    assert [item.slug for item in list_projects(base=root).projects] == ["first", "second"]
