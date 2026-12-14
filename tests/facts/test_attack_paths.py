"""Attack path engine: closed link shapes, stable ids, and bounded search."""

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

from drystone.facts import attack_paths as ap
from drystone.facts.attack_paths import (
    AttackPath,
    LinkStatus,
    LinkType,
    PathLink,
    search_paths,
)

REGION = "eu-west-1"
NODE_SOURCE = "internet"
NODE_START = "role:arn:aws:iam::123456789012:role/app"
NODE_DATA = "bucket:arn:aws:s3:::customer-exports"

MECHANISM = {
    LinkType.entry: "public_entry",
    LinkType.network: "network_reach",
    LinkType.identity: "role_assumption",
    LinkType.indirect: "code_change_role",
    LinkType.data: "store_read",
    LinkType.credential: "plaintext_credential",
}


def link(source, target, kind=LinkType.identity, *, status="verified", actions=("sts:AssumeRole",)):
    return PathLink(
        type=kind,
        source=source,
        target=target,
        mechanism=MECHANISM[kind],
        evidence=("iam/role_trust",),
        status=status,
        api_actions=actions,
        region=REGION,
    )


def route(start, *hops):
    """Links from start through (kind, target) hops, in order."""
    out, source = [], start
    for kind, target in hops:
        out.append(link(source, target, kind))
        source = target
    return out


def graph_of(*routes):
    links = []
    for item in routes:
        links.extend(item)
    return links


# --- closed link shape -------------------------------------------------------


def test_link_accepts_a_closed_shape():
    item = link(NODE_START, NODE_DATA, LinkType.data, actions=("s3:GetObject",))
    assert item.status is LinkStatus.verified
    assert item.api_actions == ("s3:GetObject",)


@pytest.mark.parametrize(
    "field,value",
    [
        ("note", "free text from the account"),
        ("value", "AKIAEXAMPLE"),
        ("secret", "hunter2"),
    ],
)
def test_link_rejects_unknown_fields(field, value):
    data = link(NODE_START, NODE_DATA, LinkType.data).model_dump()
    data[field] = value
    with pytest.raises(ValidationError):
        PathLink.model_validate(data)


def test_link_rejects_mechanism_outside_its_type():
    with pytest.raises(ValidationError):
        PathLink(
            type=LinkType.network,
            source=NODE_START,
            target=NODE_DATA,
            mechanism="role_assumption",
            evidence=("ec2/route_tables",),
            status="verified",
            api_actions=(),
            region=REGION,
        )


@pytest.mark.parametrize(
    "node",
    [
        "Prod DB, owner is Acme",
        "ops@example.com",
        "bucket:10.0.0.12 backup",
        "bucket:10.0.0.12",
        "ext-account:Acme Corp",
        "ext-account:12345",
    ],
)
def test_nodes_reject_free_text_emails_addresses_and_account_names(node):
    with pytest.raises(ValidationError):
        link(node, NODE_DATA, LinkType.data)


def test_external_account_appears_only_as_account_id():
    item = link("ext-account:210987654321", NODE_START, LinkType.identity)
    assert item.source == "ext-account:210987654321"


@pytest.mark.parametrize("evidence", [("iam roles",), ("../secrets",), ("",), ()])
def test_each_link_must_cite_evidence_keys(evidence):
    with pytest.raises(ValidationError):
        PathLink(
            type=LinkType.identity,
            source=NODE_START,
            target=NODE_DATA,
            mechanism="role_assumption",
            evidence=evidence,
            status="verified",
            api_actions=(),
            region=REGION,
        )


@pytest.mark.parametrize("action", ["s3 GetObject", "Delete everything", "*"])
def test_api_actions_use_iam_names_only(action):
    with pytest.raises(ValidationError):
        link(NODE_START, NODE_DATA, LinkType.data, actions=(action,))


def test_region_is_a_real_region_or_global():
    with pytest.raises(ValidationError):
        PathLink(
            type=LinkType.data,
            source=NODE_START,
            target=NODE_DATA,
            mechanism="store_read",
            evidence=("s3/bucket_policy",),
            status="verified",
            api_actions=("s3:GetObject",),
            region="the-moon",
        )


# --- path shape -------------------------------------------------------------


def test_path_requires_contiguous_links_from_start_to_objective():
    good = route(
        NODE_SOURCE,
        (LinkType.entry, NODE_START),
        (LinkType.identity, "role:arn:aws:iam::123456789012:role/b"),
        (LinkType.data, NODE_DATA),
    )
    AttackPath(
        start=NODE_SOURCE,
        start_kind="public_entry",
        objective=NODE_DATA,
        objective_kind="data_store",
        links=tuple(good),
    )
    broken = (good[0], good[2])
    with pytest.raises(ValidationError):
        AttackPath(
            start=NODE_SOURCE,
            start_kind="public_entry",
            objective=NODE_DATA,
            objective_kind="data_store",
            links=broken,
        )


def test_path_is_limited_to_six_links():
    nodes = [f"role:arn:aws:iam::123456789012:role/r{i}" for i in range(7)]
    seven = [link(nodes[i], nodes[i + 1]) for i in range(6)] + [
        link(nodes[6], NODE_DATA, LinkType.data)
    ]
    with pytest.raises(ValidationError):
        AttackPath(
            start=nodes[0],
            start_kind="identity",
            objective=NODE_DATA,
            objective_kind="data_store",
            links=tuple(seven),
        )


def test_path_id_depends_only_on_start_objective_and_type_sequence():
    a = route(
        NODE_SOURCE,
        (LinkType.entry, "role:arn:aws:iam::123456789012:role/a"),
        (LinkType.identity, NODE_DATA),
    )
    b = route(
        NODE_SOURCE,
        (LinkType.entry, "role:arn:aws:iam::123456789012:role/b"),
        (LinkType.identity, NODE_DATA),
    )
    c = route(
        NODE_SOURCE,
        (LinkType.entry, "role:arn:aws:iam::123456789012:role/a"),
        (LinkType.network, NODE_DATA),
    )
    assert ap.path_id(NODE_SOURCE, NODE_DATA, a) == ap.path_id(NODE_SOURCE, NODE_DATA, b)
    assert ap.path_id(NODE_SOURCE, NODE_DATA, a) != ap.path_id(NODE_SOURCE, NODE_DATA, c)
    assert ap.path_id(NODE_SOURCE, NODE_DATA, a).startswith("ap-")


# --- search -----------------------------------------------------------------


def test_finds_internet_to_data_chain_with_every_link_verified():
    chain = route(
        NODE_SOURCE,
        (LinkType.entry, "role:arn:aws:iam::123456789012:role/app"),
        (LinkType.network, "role:arn:aws:iam::123456789012:role/worker"),
        (LinkType.identity, NODE_DATA),
    )
    result = search_paths(
        graph_of(chain),
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert len(result.paths) == 1
    found = result.paths[0]
    assert len(found.links) == 3
    assert found.confirmable is True
    assert result.truncated == 0


def test_missing_link_means_no_path():
    full = route(
        NODE_SOURCE,
        (LinkType.entry, "role:arn:aws:iam::123456789012:role/app"),
        (LinkType.network, "role:arn:aws:iam::123456789012:role/app2"),
        (LinkType.data, NODE_DATA),
    )
    broken = [item for item in full if item.type is not LinkType.network]
    result = search_paths(
        broken,
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert result.paths == ()
    assert result.truncated == 0


def test_deduced_link_keeps_path_but_not_confirmable():
    route = [
        link(NODE_SOURCE, NODE_START, LinkType.entry),
        link(NODE_START, NODE_DATA, LinkType.data, status="deduced", actions=("s3:GetObject",)),
    ]
    result = search_paths(
        route,
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert len(result.paths) == 1
    assert result.paths[0].confirmable is False
    assert result.paths[0].status is LinkStatus.deduced


def test_six_links_are_found_and_seven_are_cut_and_counted():
    def route_of(length):
        nodes = (
            [NODE_SOURCE]
            + [f"role:arn:aws:iam::123456789012:role/h{i}" for i in range(length - 1)]
            + [NODE_DATA]
        )
        return [link(nodes[i], nodes[i + 1], LinkType.identity) for i in range(length)]

    found = search_paths(
        route_of(6),
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert [len(item.links) for item in found.paths] == [6]

    cut = search_paths(
        route_of(7),
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert cut.paths == ()
    assert cut.truncated >= 1


def test_per_pair_cap_counts_the_candidates_it_drops():
    routes = []
    kinds = [
        [LinkType.network],
        [LinkType.identity],
        [LinkType.indirect],
        [LinkType.credential],
    ]
    for index, sequence in enumerate(kinds):
        middle = f"role:arn:aws:iam::123456789012:role/m{index}"
        routes.append(
            [link(NODE_SOURCE, middle, LinkType.entry), link(middle, NODE_DATA, sequence[0])]
        )
    result = search_paths(
        graph_of(*routes),
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
        per_pair_limit=2,
    )
    assert len(result.paths) == 2
    assert result.truncated == 2


def test_same_type_sequence_is_deduplicated_and_verified_route_wins():
    x = "role:arn:aws:iam::123456789012:role/x"
    y = "role:arn:aws:iam::123456789012:role/y"
    deduced = [
        link(NODE_SOURCE, x, LinkType.entry),
        link(x, NODE_DATA, LinkType.data, status="deduced"),
    ]
    verified = [
        link(NODE_SOURCE, y, LinkType.entry),
        link(y, NODE_DATA, LinkType.data),
    ]
    result = search_paths(
        graph_of(deduced, verified),
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert len(result.paths) == 1
    assert result.paths[0].confirmable is True
    assert result.paths[0].links[0].target == y


def test_no_outgoing_links_means_no_path_and_no_truncation():
    result = search_paths(
        [link(NODE_SOURCE, NODE_START, LinkType.entry)],
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert result.paths == ()
    assert result.truncated == 0


def test_cycles_do_not_loop_forever():
    a = "role:arn:aws:iam::123456789012:role/a"
    b = "role:arn:aws:iam::123456789012:role/b"
    cycle = [
        link(NODE_SOURCE, a, LinkType.entry),
        link(a, b, LinkType.identity),
        link(b, a, LinkType.identity),
        link(b, NODE_DATA, LinkType.data),
    ]
    result = search_paths(
        cycle,
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert [len(item.links) for item in result.paths] == [3]


def test_search_is_deterministic():
    routes = [
        route(
            NODE_SOURCE,
            (LinkType.entry, "role:arn:aws:iam::123456789012:role/p"),
            (LinkType.data, NODE_DATA),
        ),
        route(
            NODE_SOURCE,
            (LinkType.entry, "role:arn:aws:iam::123456789012:role/q"),
            (LinkType.data, NODE_DATA),
        ),
    ]
    first = search_paths(
        graph_of(*routes),
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    second = search_paths(
        list(reversed(graph_of(*routes))),
        starts={NODE_SOURCE: "public_entry"},
        objectives={NODE_DATA: "data_store"},
    )
    assert first == second


def test_search_rejects_a_limit_above_six_links():
    with pytest.raises(ValueError):
        search_paths([], starts={}, objectives={}, max_links=7)


def test_engine_module_makes_no_aws_calls_or_collector_imports():
    source = Path(ap.__file__).read_text(encoding="utf-8")
    banned = ("boto3", "botocore", "drystone.collect")
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not [name for name in imported if name.startswith(banned)]
