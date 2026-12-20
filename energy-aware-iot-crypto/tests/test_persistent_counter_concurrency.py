"""Independent-store persistent counter concurrency tests."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)


def test_concurrent_counter_allocations_are_unique(tmp_path):

    database = str(tmp_path / "concurrent.sqlite3")

    store_count = 8
    allocations_per_store = 25

    stores = [
        CheckpointVersionStore(database)
        for _ in range(store_count)
    ]

    total = store_count * allocations_per_store

    def allocate(index):

        store = stores[index % store_count]

        return store.allocate_persistent_counter(
            "DEVICE_CONCURRENT",
            "session",
        )

    with ThreadPoolExecutor(max_workers=16) as executor:

        futures = [
            executor.submit(allocate, index)
            for index in range(total)
        ]

        results = [
            future.result(timeout=60)
            for future in futures
        ]

    assert len(results) == total
    assert len(set(results)) == total
    assert sorted(results) == list(range(1, total + 1))

    reopened = CheckpointVersionStore(database)

    assert reopened.get_persistent_counter(
        "DEVICE_CONCURRENT",
        "session",
    ) == total


def test_concurrent_compare_and_swap_allows_one_winner(tmp_path):

    database = str(tmp_path / "counter_cas.sqlite3")

    first = CheckpointVersionStore(database)
    second = CheckpointVersionStore(database)

    first.allocate_persistent_counter(
        "DEVICE_CAS",
        "session",
    )

    barrier = Barrier(2)

    def advance(store):

        barrier.wait(timeout=15)

        try:
            store.advance_persistent_counter(
                "DEVICE_CAS",
                "session",
                expected_value=1,
                new_value=2,
            )

            return "accepted"

        except ValueError:
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(advance, first),
            executor.submit(advance, second),
        ]

        outcomes = [
            future.result(timeout=30)
            for future in futures
        ]

    assert outcomes.count("accepted") == 1
    assert outcomes.count("rejected") == 1

    assert first.get_persistent_counter(
        "DEVICE_CAS",
        "session",
    ) == 2


def test_counter_persists_after_concurrent_store_reopening(tmp_path):

    database = str(tmp_path / "reopen.sqlite3")

    first = CheckpointVersionStore(database)

    allocated = [
        first.allocate_persistent_counter(
            "DEVICE_RESTART",
            "initialization",
        )
        for _ in range(10)
    ]

    second = CheckpointVersionStore(database)

    assert allocated == list(range(1, 11))

    assert second.get_persistent_counter(
        "DEVICE_RESTART",
        "initialization",
    ) == 10

    assert second.allocate_persistent_counter(
        "DEVICE_RESTART",
        "initialization",
    ) == 11


def test_stale_compare_and_swap_cannot_decrease_counter(tmp_path):

    database = str(tmp_path / "stale.sqlite3")

    first = CheckpointVersionStore(database)
    second = CheckpointVersionStore(database)

    first.allocate_persistent_counter(
        "DEVICE_STALE",
        "session",
    )

    with pytest.raises(ValueError):

        second.advance_persistent_counter(
            "DEVICE_STALE",
            "session",
            expected_value=0,
            new_value=1,
        )

    assert first.get_persistent_counter(
        "DEVICE_STALE",
        "session",
    ) == 1
