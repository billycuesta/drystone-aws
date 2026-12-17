"""Inventory item facts remain complete and exactly selectable."""

import re

import pytest

from tests.mcp.test_data_store_inventory import EAST, inventory, regions, review, saved


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("item", ["1.3", "1.4", "1.9"])
def test_inventory_items_page_every_type_and_filter_exactly(tmp_path, language, item):
    types = [f"example_type_{number:02d}" for number in range(180)]
    entries = [regions(EAST)] + [
        saved(f"inventory/{kind}", EAST, inventory([{"Name": kind}]), "example:List")
        for kind in types
    ]
    _, _, tool, _ = review(tmp_path, language, entries, mode="legacy")

    def read(**kwargs):
        return tool("phase_facts", item_id=item, detail=True, **kwargs)

    first = read()
    assert "Page 1 of" in first or "Página 1 de" in first
    total = int(re.search(r"(?:of|de) (\d+)", first).group(1))
    assert total > 1
    all_pages = "\n".join(read(page=number) for number in range(1, total + 1))
    for kind in types:
        assert f"{EAST} | {kind} | 1 | collected" in all_pages
        assert f"inventory/{kind}@{EAST}]]" in all_pages
    assert "exceeded the output limit" not in all_pages
    assert "Limit" in first or "Límite" in first
    exact = read(resource_type=types[-1], region=EAST, page=2)
    assert types[-1] in exact
    assert types[0] not in exact
    assert types[-1] not in read(resource_type=types[-1] + "x", region=EAST)
