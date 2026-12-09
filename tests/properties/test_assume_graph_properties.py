from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.iam.assume_graph import (
    AssumeEdge,
    AssumeNode,
    EdgeBasis,
    analyze_trust,
    build_edges,
    search,
)

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/Admin"
USER_NAMES = st.lists(
    st.text(alphabet=tuple("abc"), min_size=1, max_size=4), min_size=1, max_size=5, unique=True
)
EDGE_NAMES = st.lists(
    st.tuples(
        st.sampled_from(("user/a", "user/b", "role/x", "role/y")),
        st.sampled_from(("role/x", "role/y", "role/Admin")),
        st.booleans(),
    ),
    min_size=0,
    max_size=8,
)


def _trust_doc(principals: list[str]) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": principals},
        },
    }


def _allow_assume_doc(role_arn: str = ROLE_ARN) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn},
    }


def _node(name: str) -> AssumeNode:
    return AssumeNode(
        node_id=f"user/{name}",
        arn=f"arn:aws:iam::{ACCOUNT}:user/{name}",
        documents=(_allow_assume_doc(),),
    )


def _edge(source: str, target: str, confirmed: bool = True) -> AssumeEdge:
    return AssumeEdge(
        source=source, target=target, basis=EdgeBasis.TRUST_NAMED, confirmed=confirmed
    )


def _edge_set(edges: tuple[AssumeEdge, ...]) -> frozenset[tuple[str, str, bool]]:
    return frozenset((edge.source, edge.target, edge.confirmed) for edge in edges)


def _paths(result) -> tuple[tuple[str, ...] | None, tuple[str, ...] | None, int, bool]:
    return result.path, result.tentative_path, result.start_count, result.truncated


@given(USER_NAMES, st.text(alphabet=tuple("abc"), min_size=1, max_size=4))
def test_adding_trust_edge_never_removes_assume_graph_edges(names: list[str], extra: str):
    nodes = tuple(_node(name) for name in names)
    base_principals = [nodes[0].arn]
    extra_principals = base_principals + [f"arn:aws:iam::{ACCOUNT}:user/{extra}"]
    base = build_edges(
        target="role/Admin",
        target_arn=ROLE_ARN,
        analysis=analyze_trust(_trust_doc(base_principals), account_id=ACCOUNT, partition="aws"),
        nodes=nodes,
    )
    expanded = build_edges(
        target="role/Admin",
        target_arn=ROLE_ARN,
        analysis=analyze_trust(_trust_doc(extra_principals), account_id=ACCOUNT, partition="aws"),
        nodes=nodes,
    )

    assert _edge_set(base) <= _edge_set(expanded)


@given(USER_NAMES)
def test_consistent_principal_renaming_preserves_edge_shape(names: list[str]):
    nodes = tuple(_node(name) for name in names)
    principals = [node.arn for node in nodes]
    renamed_nodes = tuple(
        AssumeNode(
            node_id=node.node_id.replace("user/", "user/renamed-"),
            arn=node.arn.replace(":user/", ":user/renamed-"),
            documents=node.documents,
        )
        for node in nodes
    )
    renamed_principals = [principal.replace(":user/", ":user/renamed-") for principal in principals]

    original = build_edges(
        target="role/Admin",
        target_arn=ROLE_ARN,
        analysis=analyze_trust(_trust_doc(principals), account_id=ACCOUNT, partition="aws"),
        nodes=nodes,
    )
    renamed = build_edges(
        target="role/Admin",
        target_arn=ROLE_ARN,
        analysis=analyze_trust(_trust_doc(renamed_principals), account_id=ACCOUNT, partition="aws"),
        nodes=renamed_nodes,
    )

    original_shape = sorted(edge.target for edge in original)
    renamed_shape = sorted(edge.target for edge in renamed)
    assert original_shape == renamed_shape
    assert len(original) == len(renamed)


@given(EDGE_NAMES)
def test_search_is_deterministic_for_same_input(edges_data: list[tuple[str, str, bool]]):
    edges = tuple(_edge(source, target, confirmed) for source, target, confirmed in edges_data)
    kwargs = {"sources": ("user/a", "user/b"), "target": "role/Admin", "max_depth": 5}

    assert _paths(search(edges, **kwargs)) == _paths(search(edges, **kwargs))


@given(EDGE_NAMES)
def test_adding_edge_never_removes_reachability(edges_data: list[tuple[str, str, bool]]):
    edges = tuple(_edge(source, target, confirmed) for source, target, confirmed in edges_data)
    added = _edge("user/a", "role/Admin", True)
    kwargs = {"sources": ("user/a", "user/b"), "target": "role/Admin", "max_depth": 5}
    before = search(edges, **kwargs)
    after = search(edges + (added,), **kwargs)

    assert not (before.path is not None and after.path is None)
    assert not (
        before.tentative_path is not None and after.path is None and after.tentative_path is None
    )
