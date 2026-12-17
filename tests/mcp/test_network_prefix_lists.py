"""Both network-path locales show cited prefix-list detail on paged output."""

import re

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.facts.test_network_paths import ENIS, GROUPS, REGION, eni, entry
from tests.facts.test_network_prefix_lists import (
    LISTS,
    SERVICE,
    aws_list,
    customer,
    use_prefix_group,
)
from tests.facts.test_network_routing import internet_fixture
from tests.mcp.test_reading import call_server_tool, clean_read, make_project, save_full_snapshot


@pytest.mark.parametrize(
    ("language", "customer_label", "entry_label", "service_label", "page_label"),
    [
        ("en", "Customer prefix list", "Matching entry", "AWS service", "Page"),
        ("es", "Lista de prefijos del cliente", "Entrada coincidente", "Servicio de AWS", "Página"),
    ],
)
def test_prefix_list_labels_and_citations(
    tmp_path, language, customer_label, entry_label, service_label, page_label
):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=tmp_path)
    rows = internet_fixture()
    use_prefix_group(rows, "pl-customer")
    rows[GROUPS].append(dict(rows[GROUPS][0], SecurityGroupRuleId="sgr-aws", PrefixListId="pl-aws"))
    rows[LISTS] = [customer("0.0.0.0/0"), aws_list()]
    for index in range(12):
        rows[ENIS].append(
            eni(
                f"extra{index}",
                f"10.0.2.{index + 2}",
                "subnet-b",
                ["sg-b"],
                Attachment={"InstanceId": "i-b"},
                Association={"PublicIp": f"198.51.100.{index + 1}"},
            )
        )
    snapshot = save_full_snapshot(
        directory, project, tuple(entry(key, value) for key, value in rows.items())
    )
    server = build_server(project.slug, base=tmp_path)

    def call(destination, page=1):
        return clean_read(
            call_server_tool(
                server,
                "network_path",
                source="i-b",
                destination=destination,
                protocol="tcp",
                port=88,
                page=page,
            )
        )

    first = call("internet")
    total = int(re.match(rf"{page_label} 1 (?:of|de) (\d+)", first)[1])
    assert total > 1
    pages = [first, *(call("internet", page) for page in range(2, total + 1))]
    assert all(len(page) <= 4096 for page in pages)
    text = "\n".join(pages)
    assert f"{customer_label}: pl-customer (approved-subnets)" in text
    assert f"{entry_label}: 0.0.0.0/0" in text
    assert f"[[evidence:{snapshot}/{LISTS}@{REGION}]]" in text

    service = call(SERVICE)
    assert f"{service_label}: s3 (pl-aws)" in service
