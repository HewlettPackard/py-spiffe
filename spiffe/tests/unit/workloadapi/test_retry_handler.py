"""
(C) Copyright 2021 Hewlett Packard Enterprise Development LP

Licensed under the Apache License, Version 2.0 (the "License"); you may
not use this file except in compliance with the License. You may obtain
a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations
under the License.
"""

import math

import pytest

from spiffe.workloadapi.workload_api_client import RetryHandler, RetryPolicy


def test_get_backoff_grows_exponentially_until_capped() -> None:
    handler = RetryHandler(
        RetryPolicy(base_backoff_in_seconds=1, backoff_factor=2, max_backoff=10)
    )

    assert [handler.get_backoff() for _ in range(6)] == [1, 2, 4, 8, 10, 10]
    assert handler.attempt == 6


def test_get_backoff_default_policy_values_are_unchanged() -> None:
    handler = RetryHandler()

    assert [handler.get_backoff() for _ in range(8)] == [
        0.1,
        0.2,
        0.4,
        0.8,
        1.6,
        3.2,
        5,
        5,
    ]


@pytest.mark.parametrize('attempt', [1023, 1024, 1100, 5000, 100_000])
@pytest.mark.parametrize(
    'policy',
    [
        RetryPolicy(),
        RetryPolicy(backoff_factor=10, max_backoff=30),
        RetryPolicy(base_backoff_in_seconds=1.0, backoff_factor=1000, max_backoff=60),
        RetryPolicy(base_backoff_in_seconds=0.001, backoff_factor=2, max_backoff=1),
    ],
)
def test_get_backoff_never_raises_and_is_capped_for_large_attempts(
    policy: RetryPolicy, attempt: int
) -> None:
    handler = RetryHandler(policy)
    handler.attempt = attempt

    backoff = handler.get_backoff()

    assert math.isfinite(backoff)
    assert backoff == policy.max_backoff
    assert handler.attempt == attempt + 1


@pytest.mark.parametrize('base', [0, 0.0])
def test_get_backoff_zero_base_stays_zero_for_large_attempts(base: float) -> None:
    handler = RetryHandler(RetryPolicy(base_backoff_in_seconds=base))
    handler.attempt = 1100

    assert handler.get_backoff() == 0


def test_get_backoff_constant_factor_does_not_grow() -> None:
    handler = RetryHandler(
        RetryPolicy(base_backoff_in_seconds=0.5, backoff_factor=1, max_backoff=5)
    )
    handler.attempt = 5000

    assert handler.get_backoff() == 0.5
