"""The guard that stops tests from ever touching anything but the local test database."""

from __future__ import annotations

import pytest

from tests.support.database import TEST_DATABASE, UnsafeTestDatabaseError, assert_safe_test_database

SAFE = {"database": TEST_DATABASE, "host": "localhost", "port": 5433, "dev_database": "accesshub"}


def test_local_test_database_is_allowed() -> None:
    assert_safe_test_database(**SAFE)
    assert_safe_test_database(**{**SAFE, "host": "127.0.0.1"})


@pytest.mark.parametrize(
    "override",
    [
        {"database": "accesshub"},  # the development database
        {"database": "postgres"},
        {"database": "accesshub_test2"},
        {"database": "ACCESSHUB_TEST"},
        {"dev_database": TEST_DATABASE},  # dev configured with the test name: they would collide
        {"host": "db.example.com"},
        {"host": "10.0.0.5"},
        {"port": 5432},  # the separate local PostgreSQL installation
    ],
)
def test_anything_else_is_refused(override) -> None:
    with pytest.raises(UnsafeTestDatabaseError):
        assert_safe_test_database(**{**SAFE, **override})


def test_test_database_name_is_a_code_constant() -> None:
    assert TEST_DATABASE == "accesshub_test"
