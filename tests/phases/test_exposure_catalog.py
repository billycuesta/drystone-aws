from drystone.phases.loader import get_item_title, get_phase, get_phase_title


def test_phase_2_declares_the_script_and_surfaces():
    phase = get_phase("phase-2")
    assert tuple(item.id for item in phase.items) == tuple(f"2.{n}" for n in range(1, 15))
    assert tuple(item.required for item in phase.items) == (True,) * 13 + (False,)
    assert get_phase_title(phase.id, "es") == "Exposición a internet"
    assert all(get_item_title(item.id, "es") != item.title for item in phase.items)
    catalog = phase.items[0].background
    for surface in (
        "Elastic IP",
        "Global Accelerator",
        "AppSync",
        "App Runner",
        "ECR",
        "Neptune",
        "EKS",
        "MSK",
        "Access Analyzer",
        "Cognito",
        "Route 53",
        "ACM",
    ):
        assert surface in catalog
    assert [item.id for item in phase.items if any(ref.facts for ref in item.evidence)] == [
        f"2.{n}" for n in (*range(1, 6), 6, 7, 8, 9, 10, 11, 12, 13, 14)
    ]
