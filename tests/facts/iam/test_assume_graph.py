"""Unit tests for the assume-role graph helpers."""

import time

import pytest

from drystone.facts.iam.assume_graph import (
    EdgeBasis,
    IdentityState,
    analyze_trust,
    build_edges,
    identity_assume_state,
    search,
)

ACCT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCT}:role/Admin"
USER_ARN = f"arn:aws:iam::{ACCT}:user/alice"


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(principal, action="sts:AssumeRole", condition=None):
    statement = {"Effect": "Allow", "Action": action, "Principal": principal}
    if condition:
        statement["Condition"] = condition
    return statement


def assume_on(*resources, effect="Allow", condition=None):
    statement = {"Effect": effect, "Action": "sts:AssumeRole", "Resource": list(resources)}
    if condition:
        statement["Condition"] = condition
    return statement


class TestAnalyzeTrust:
    def test_exact_principal_arn_is_named_directly(self):
        analysis = analyze_trust(doc(allow({"AWS": USER_ARN})), account_id=ACCT, partition="aws")

        assert len(analysis.grants) == 1
        assert analysis.grants[0].exact_arns == (USER_ARN,)
        assert analysis.grants[0].account_wide is False

    def test_account_root_and_bare_account_id_are_account_wide(self):
        for principal in ({"AWS": f"arn:aws:iam::{ACCT}:root"}, {"AWS": ACCT}):
            analysis = analyze_trust(doc(allow(principal)), account_id=ACCT, partition="aws")

            assert analysis.grants[0].account_wide is True, principal

    def test_account_scoped_pattern_is_neither_named_nor_account_wide(self):
        analysis = analyze_trust(
            doc(allow({"AWS": f"arn:aws:iam::{ACCT}:role/*"})), account_id=ACCT, partition="aws"
        )

        assert analysis.grants[0].account_patterns == (f"arn:aws:iam::{ACCT}:role/*",)

    def test_service_foreign_and_public_principals_are_out_of_scope(self):
        analysis = analyze_trust(
            doc(
                allow({"Service": "lambda.amazonaws.com"}),
                allow({"AWS": "arn:aws:iam::999999999999:root"}),
                allow("*"),
                allow({"Federated": "cognito-identity.amazonaws.com"}),
            ),
            account_id=ACCT,
            partition="aws",
        )

        assert analysis.grants == ()
        joined = " ".join(analysis.out_of_scope)
        assert "lambda.amazonaws.com" in joined
        assert "999999999999" in joined
        assert "public principal" in joined
        assert "cognito-identity.amazonaws.com" in joined

    def test_effective_condition_is_annotated_not_dropped(self):
        analysis = analyze_trust(
            doc(
                allow({"AWS": USER_ARN}, condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}})
            ),
            account_id=ACCT,
            partition="aws",
        )

        assert analysis.grants[0].exact_arns == (USER_ARN,)
        assert "aws:PrincipalOrgID 'o-1' via StringEquals" in analysis.grants[0].notes

    def test_unevaluable_condition_marks_the_grant_unknown(self):
        analysis = analyze_trust(
            doc(
                allow(
                    {"AWS": USER_ARN}, condition={"FutureOperator": {"aws:PrincipalOrgID": "o-1"}}
                )
            ),
            account_id=ACCT,
            partition="aws",
        )

        assert analysis.grants[0].unknown
        assert "FutureOperator" in analysis.grants[0].unknown[0]

    def test_unsatisfiable_condition_does_not_create_a_trust_grant(self):
        analysis = analyze_trust(
            doc(
                allow(
                    {"AWS": USER_ARN},
                    condition={"NumericLessThan": {"aws:MultiFactorAuthAge": 0}},
                )
            ),
            account_id=ACCT,
            partition="aws",
        )

        assert analysis.grants == ()

    @pytest.mark.parametrize(
        "condition",
        [
            {"Bool": {"aws:SecureTransport": ["true", "false"]}},
            {"StringEquals": {"aws:PrincipalTag/team": ["red", "blue"]}},
            {"StringEquals": {"sts:ExternalId": ["a", "b"]}},
        ],
    )
    def test_multi_valued_conditions_are_or_semantics_and_keep_the_grant(self, condition):
        # IAM ORs the values of one key: these conditions are satisfiable (the Bool one always),
        # so dropping the grant would hide a real escalation path.
        analysis = analyze_trust(
            doc(allow({"AWS": USER_ARN}, condition=condition)),
            account_id=ACCT,
            partition="aws",
        )

        assert len(analysis.grants) == 1

    def test_statements_that_do_not_grant_assume_role_are_ignored(self):
        analysis = analyze_trust(
            doc(
                allow({"AWS": USER_ARN}, action="sts:TagSession"),
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Principal": {"AWS": USER_ARN},
                    "NotResource": f"arn:aws:iam::{ACCT}:role/*",
                },
            ),
            account_id=ACCT,
            partition="aws",
        )

        assert [grant.exact_arns for grant in analysis.grants] == [(USER_ARN,)]

    def test_malformed_trust_is_reported_as_a_problem(self):
        analysis = analyze_trust("not json at all", account_id=ACCT, partition="aws")

        assert analysis.problem
        assert analysis.grants == ()


class TestIdentityAssumeState:
    def test_allow_covering_the_role_is_allowed(self):
        assessment = identity_assume_state([doc(assume_on(ROLE_ARN))], ROLE_ARN)

        assert assessment.state is IdentityState.ALLOWED

    def test_unconditional_deny_covering_the_role_cancels(self):
        assessment = identity_assume_state(
            [doc(assume_on(ROLE_ARN), assume_on(ROLE_ARN, effect="Deny"))], ROLE_ARN
        )

        assert assessment.state is IdentityState.CANCELLED

    def test_narrow_deny_does_not_cancel(self):
        assessment = identity_assume_state(
            [
                doc(
                    assume_on(ROLE_ARN),
                    assume_on("arn:aws:iam::999999999999:role/Other", effect="Deny"),
                )
            ],
            ROLE_ARN,
        )

        assert assessment.state is IdentityState.ALLOWED

    def test_wildcard_resource_matches_with_the_iam_glob(self):
        assessment = identity_assume_state(
            [doc(assume_on(f"arn:aws:iam::{ACCT}:role/*"))], ROLE_ARN
        )

        assert assessment.state is IdentityState.ALLOWED

    def test_nothing_granting_assume_role_is_absent(self):
        assessment = identity_assume_state([doc(assume_on("arn:aws:s3:::bucket"))], ROLE_ARN)

        assert assessment.state is IdentityState.ABSENT

    def test_conditioned_allow_is_allowed_and_annotated(self):
        assessment = identity_assume_state(
            [doc(assume_on(ROLE_ARN, condition={"StringEquals": {"aws:PrincipalOrgID": "o-2"}}))],
            ROLE_ARN,
        )

        assert assessment.state is IdentityState.ALLOWED
        assert "aws:PrincipalOrgID 'o-2' via StringEquals" in assessment.notes

    def test_unevaluable_condition_is_unknown(self):
        assessment = identity_assume_state(
            [doc(assume_on(ROLE_ARN, condition={"Odd": {"x": "y"}}))], ROLE_ARN
        )

        assert assessment.state is IdentityState.UNKNOWN

    def test_malformed_document_is_unknown_not_absent(self):
        assessment = identity_assume_state(["{"], ROLE_ARN)

        assert assessment.state is IdentityState.UNKNOWN


class TestBuildEdges:
    def _node(self, node_id, arn, documents=()):
        from drystone.facts.iam.assume_graph import AssumeNode

        return AssumeNode(node_id=node_id, arn=arn, documents=tuple(documents))

    def test_named_principal_gets_a_confirmed_trust_edge(self):
        analysis = analyze_trust(doc(allow({"AWS": USER_ARN})), account_id=ACCT, partition="aws")
        edges = build_edges(
            target="role/Admin",
            target_arn=ROLE_ARN,
            analysis=analysis,
            nodes=(self._node("user/alice", USER_ARN),),
        )

        assert [(edge.source, edge.basis, edge.confirmed) for edge in edges] == [
            ("user/alice", EdgeBasis.TRUST_NAMED, True)
        ]

    def test_account_wide_trust_needs_the_identity_grant(self):
        analysis = analyze_trust(
            doc(allow({"AWS": f"arn:aws:iam::{ACCT}:root"})), account_id=ACCT, partition="aws"
        )
        granted = self._node("user/alice", USER_ARN, [doc(assume_on(ROLE_ARN))])
        not_granted = self._node(
            "user/bob", f"arn:aws:iam::{ACCT}:user/bob", [doc(assume_on("arn:aws:s3:::x"))]
        )

        edges = build_edges(
            target="role/Admin",
            target_arn=ROLE_ARN,
            analysis=analysis,
            nodes=(granted, not_granted),
        )

        assert [edge.source for edge in edges] == ["user/alice"]
        assert edges[0].basis is EdgeBasis.IDENTITY

    def test_identity_grant_cancelled_by_deny_produces_no_edge(self):
        analysis = analyze_trust(doc(allow({"AWS": ACCT})), account_id=ACCT, partition="aws")
        node = self._node(
            "user/alice", USER_ARN, [doc(assume_on(ROLE_ARN), assume_on(ROLE_ARN, effect="Deny"))]
        )

        assert (
            build_edges(target="role/Admin", target_arn=ROLE_ARN, analysis=analysis, nodes=(node,))
            == ()
        )

    def test_undetermined_identity_grant_yields_an_unconfirmed_edge(self):
        analysis = analyze_trust(doc(allow({"AWS": ACCT})), account_id=ACCT, partition="aws")
        node = self._node(
            "user/alice",
            USER_ARN,
            [doc(assume_on(ROLE_ARN, condition={"FutureOperator": {"aws:SourceArn": "x"}}))],
        )

        edges = build_edges(
            target="role/Admin", target_arn=ROLE_ARN, analysis=analysis, nodes=(node,)
        )

        assert len(edges) == 1
        assert edges[0].confirmed is False

    def test_unresolved_documents_make_the_identity_edge_unconfirmed(self):
        from drystone.facts.iam.assume_graph import AssumeNode

        analysis = analyze_trust(doc(allow({"AWS": ACCT})), account_id=ACCT, partition="aws")
        node = AssumeNode(
            node_id="user/alice",
            arn=USER_ARN,
            documents=(),
            missing_documents=(f"arn:aws:iam::{ACCT}:policy/AssumeAdmin",),
        )

        edges = build_edges(
            target="role/Admin", target_arn=ROLE_ARN, analysis=analysis, nodes=(node,)
        )

        assert len(edges) == 1 and edges[0].confirmed is False
        assert "AssumeAdmin" in edges[0].reason


class TestSearch:
    def test_shortest_path_wins_over_a_longer_one(self):
        edges = (
            _edge("user/alice", "role/Admin"),
            _edge("user/alice", "role/step"),
            _edge("role/step", "role/other"),
            _edge("role/other", "role/Admin"),
        )

        found = search(edges, sources=("user/alice",), target="role/Admin", max_depth=10)

        assert found.path == ("user/alice", "role/Admin")
        assert found.start_count == 1

    def test_cycles_do_not_hang_and_still_reach_the_target(self):
        edges = (
            _edge("user/alice", "role/loop"),
            _edge("role/loop", "role/Admin"),
            _edge("role/Admin", "role/loop"),
        )

        found = search(edges, sources=("user/alice",), target="role/Admin", max_depth=10)

        assert found.path == ("user/alice", "role/loop", "role/Admin")

    def test_start_count_lists_every_reaching_principal(self):
        edges = (_edge("user/alice", "role/Admin"), _edge("user/bob", "role/Admin"))

        found = search(
            edges,
            sources=("user/alice", "user/bob", "user/carol"),
            target="role/Admin",
            max_depth=10,
        )

        assert found.start_count == 2

    def test_depth_limit_is_reported_as_truncated(self):
        chain = tuple(_edge(f"role/step{i}", f"role/step{i + 1}") for i in range(12))
        edges = (_edge("user/alice", "role/step0"),) + chain

        found = search(edges, sources=("user/alice",), target="role/step12", max_depth=3)

        assert found.path is None
        assert found.truncated is True

    def test_a_path_only_through_unconfirmed_edges_is_tentative(self):
        edges = (
            _edge("user/alice", "role/step"),
            _edge("role/step", "role/Admin", confirmed=False),
        )

        found = search(edges, sources=("user/alice",), target="role/Admin", max_depth=10)

        assert found.path is None
        assert found.tentative_path == ("user/alice", "role/step", "role/Admin")

    def test_no_path_at_all(self):
        found = search(
            (_edge("user/alice", "role/other"),),
            sources=("user/alice",),
            target="role/Admin",
            max_depth=10,
        )

        assert found.path is None
        assert found.tentative_path is None

    def test_max_depth_zero_is_rejected(self):
        with pytest.raises(ValueError):
            search((), sources=("user/alice",), target="role/Admin", max_depth=0)

    def test_search_matches_brute_force_on_branching_graph(self):
        edges = (
            _edge("user/alice", "role/a"),
            _edge("role/a", "role/Admin"),
            _edge("user/bob", "role/b"),
            _edge("role/b", "role/c"),
            _edge("role/c", "role/Admin"),
            _edge("user/carol", "role/orphan"),
            _edge("role/orphan", "role/orphan"),
        )
        sources = ("user/alice", "user/bob", "user/carol")

        found = search(edges, sources=sources, target="role/Admin", max_depth=10)
        expected_path, expected_count = _brute_force(edges, sources, "role/Admin", 10)

        assert found.path == expected_path
        assert found.start_count == expected_count

    def test_search_large_role_graph_completes_quickly(self):
        edges = tuple(_edge(f"role/{index}", f"role/{index + 1}") for index in range(300))
        sources = tuple(f"role/{index}" for index in range(300))

        started = time.perf_counter()
        found = search(edges, sources=sources, target="role/300", max_depth=300)
        elapsed = time.perf_counter() - started

        assert found.path == ("role/299", "role/300")
        assert found.start_count == 300
        assert elapsed < 2


def _brute_force(edges, sources, target, max_depth):
    adjacency = {}
    for edge in edges:
        adjacency.setdefault(edge.source, []).append(edge.target)
    best = None
    count = 0
    for source in sources:
        visited = {source}
        frontier = [(source, (source,))]
        reached = None
        for _depth in range(max_depth):
            following = []
            for node, path in frontier:
                for neighbour in adjacency.get(node, ()):  # pragma: no branch - tiny reference code
                    if neighbour == target:
                        reached = path + (neighbour,)
                        break
                    if neighbour not in visited:
                        visited.add(neighbour)
                        following.append((neighbour, path + (neighbour,)))
                if reached is not None:
                    break
            if reached is not None:
                break
            frontier = following
        if reached is not None:
            count += 1
            if best is None or len(reached) < len(best):
                best = reached
    return best, count


def _edge(source, target, *, confirmed=True):
    from drystone.facts.iam.assume_graph import AssumeEdge

    return AssumeEdge(
        source=source,
        target=target,
        basis=EdgeBasis.TRUST_NAMED,
        confirmed=confirmed,
    )
