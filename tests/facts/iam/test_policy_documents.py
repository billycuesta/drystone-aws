from drystone.facts.iam.policy_documents import default_document, index_policy_documents


def test_indexes_default_customer_and_aws_managed_documents():
    customer_arn = "arn:aws:iam::123456789012:policy/Scoped"
    aws_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    customer = {
        "Arn": customer_arn,
        "DefaultVersionId": "v2",
        "PolicyVersionList": [
            {"VersionId": "v1", "Document": {"Statement": []}},
            {"VersionId": "v2", "IsDefaultVersion": True, "Document": {"Statement": [1]}},
        ],
    }
    aws = {"Arn": aws_arn, "Document": {"Statement": [2]}}

    managed, local = index_policy_documents(
        {"Policies": [customer]},
        [aws],
    )

    assert managed[aws_arn] == aws["Document"]
    assert local[customer_arn] == customer["PolicyVersionList"][1]["Document"]
    assert default_document(customer) == local[customer_arn]
