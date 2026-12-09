from hypothesis import given
from hypothesis import strategies as st

from tests.facts.test_public_storage import FLAGS, GRANT, PUBLIC_ACL, bucket_sources, storage_fact


@given(
    account=st.sets(st.sampled_from(FLAGS)),
    bucket=st.sets(st.sampled_from(FLAGS)),
    new_account=st.sets(st.sampled_from(FLAGS)),
    new_bucket=st.sets(st.sampled_from(FLAGS)),
)
def test_enabling_more_block_public_access_flags_does_not_make_a_bucket_public(
    account, bucket, new_account, new_bucket
):
    before = storage_fact(bucket_sources(account, bucket, acl=[PUBLIC_ACL]))["counts"]
    after = storage_fact(
        bucket_sources(account | new_account, bucket | new_bucket, acl=[PUBLIC_ACL])
    )["counts"]
    assert after.get("public", 0) <= before.get("public", 0)


@given(
    account=st.sets(st.sampled_from(FLAGS)),
    bucket=st.sets(st.sampled_from(FLAGS)),
    level=st.sampled_from(["account", "bucket"]),
    policy=st.sampled_from(
        [GRANT, {**GRANT, "Principal": "123456789012"}, {**GRANT, "NotAction": "s3:GetObject"}]
    ),
    acl=st.sampled_from([[PUBLIC_ACL], [], [None]]),
)
def test_path_neutralizer_beats_any_grant(account, bucket, level, policy, acl):
    for flag, path in (("RestrictPublicBuckets", "policy_path"), ("IgnorePublicAcls", "acl_path")):
        settings = {"account": account, "bucket": bucket}
        settings[level] = settings[level] | {flag}
        fact = storage_fact(bucket_sources(**settings, grant=policy, acl=acl))
        assert fact["rows"][0]["values"][path] == "no"
