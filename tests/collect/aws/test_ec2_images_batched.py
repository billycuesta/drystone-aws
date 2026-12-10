from drystone.collect.aws.ec2_images import _batched


def test_empty_input_yields_nothing():
    assert list(_batched([], 3)) == []


def test_only_full_batches():
    assert list(_batched(range(6), 3)) == [(0, 1, 2), (3, 4, 5)]


def test_final_partial_batch_is_kept():
    assert list(_batched(range(7), 3)) == [(0, 1, 2), (3, 4, 5), (6,)]


def test_order_is_preserved_and_batches_are_tuples():
    items = ["ami-c", "ami-a", "ami-b", "ami-a"]
    batches = list(_batched(items, 2))
    assert batches == [("ami-c", "ami-a"), ("ami-b", "ami-a")]
    assert all(isinstance(batch, tuple) for batch in batches)


def test_generator_is_consumed_lazily_batch_by_batch():
    consumed = []

    def source():
        for item in range(5):
            consumed.append(item)
            yield item

    batches = _batched(source(), 2)
    assert consumed == []
    assert next(batches) == (0, 1)
    assert consumed == [0, 1]
    assert next(batches) == (2, 3)
    assert consumed == [0, 1, 2, 3]
    assert next(batches) == (4,)
    assert consumed == [0, 1, 2, 3, 4]
