"""Pure logbook event builder tests."""

from drystone.logbook.events import context_updates, project_created, project_updated
from drystone.project.models import ContextModel, ProjectModel


def make_project(**changes):
    values = {
        "slug": "sample",
        "name": "Sample",
        "account_id": "123456789012",
        "partition": "aws",
        "profile": "audit",
        "regions": ("us-east-1",),
        "framework": "none",
        "created_at": "2026-01-01T00:00:00Z",
        "last_opened_at": "2026-01-01T00:00:00Z",
    }
    return ProjectModel(**(values | changes))


def test_project_created_event_contains_project_identity():
    event = project_created(make_project())
    assert event == {
        "type": "project_created",
        "name": "Sample",
        "account_id": "123456789012",
        "regions": ["us-east-1"],
        "framework": "none",
        "profile": "audit",
    }


def test_context_builder_emits_changed_fields_only():
    before = ContextModel()
    after = before.model_copy(
        update={"client": before.client.model_copy(update={"name": "Client"})}
    )
    assert context_updates(before, after, origin="auditor") == [
        {
            "type": "context_updated",
            "section": "client",
            "field": "name",
            "old_value": None,
            "new_value": "Client",
            "origin": "auditor",
        }
    ]


def test_context_builder_emits_nothing_for_unchanged_fields():
    context = ContextModel()
    assert context_updates(context, context.model_copy(deep=True), origin="auditor") == []


def test_context_builder_serializes_contacts_as_one_json_list_field():
    before = ContextModel()
    after = ContextModel(contacts=[{"name": "Person", "role": "Owner", "email": "x@example.test"}])
    assert context_updates(before, after, origin="auditor") == [
        {
            "type": "context_updated",
            "section": "contacts",
            "field": "contacts",
            "old_value": [],
            "new_value": [{"name": "Person", "role": "Owner", "email": "x@example.test"}],
            "origin": "auditor",
        }
    ]


def test_context_builder_records_none_to_value_and_value_to_none():
    before = ContextModel(client={"sector": "Technology"})
    after = ContextModel(client={"sector": None})
    event = context_updates(before, after, origin="auditor")[0]
    assert (event["old_value"], event["new_value"]) == ("Technology", None)
    reverse = context_updates(after, before, origin="auditor")[0]
    assert (reverse["old_value"], reverse["new_value"]) == (None, "Technology")


def test_project_updated_builder_emits_change():
    assert project_updated("framework", "none", "PCI DSS v4.0.1") == {
        "type": "project_updated",
        "field": "framework",
        "old_value": "none",
        "new_value": "PCI DSS v4.0.1",
    }


def test_project_updated_builder_emits_nothing_for_same_value():
    assert project_updated("framework", "none", "none") is None
