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
import tracemalloc
from decimal import Decimal, localcontext
from fractions import Fraction
from typing import cast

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


# A call that forms the exact integer power at this attempt count allocates over 1 MB.
_ALLOCATION_BUDGET_BYTES = 64 * 1024


def _peak_allocation_of_get_backoff(handler: RetryHandler) -> tuple[float, int]:
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        baseline, _ = tracemalloc.get_traced_memory()
        backoff = handler.get_backoff()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return backoff, peak - baseline


@pytest.mark.parametrize(
    ('policy', 'expected'),
    [
        (RetryPolicy(base_backoff_in_seconds=0.0), 0.0),
        (RetryPolicy(base_backoff_in_seconds=0), 0.0),
        (RetryPolicy(), 5.0),
    ],
)
def test_get_backoff_does_not_form_huge_power_for_very_large_attempts(
    policy: RetryPolicy, expected: float
) -> None:
    handler = RetryHandler(policy)
    handler.attempt = 10_000_000

    backoff, allocated = _peak_allocation_of_get_backoff(handler)

    assert backoff == expected
    assert allocated < _ALLOCATION_BUDGET_BYTES


def test_get_backoff_applies_cap_to_scaled_delay_when_power_exceeds_float_range() -> None:
    handler = RetryHandler(
        RetryPolicy(base_backoff_in_seconds=1e-310, backoff_factor=2, max_backoff=86400.0)
    )
    handler.attempt = 1024

    assert handler.get_backoff() == math.ldexp(1e-310, 1024)


def test_get_backoff_caps_scaled_delay_once_it_exceeds_the_cap() -> None:
    handler = RetryHandler(
        RetryPolicy(base_backoff_in_seconds=1e-310, backoff_factor=2, max_backoff=86400.0)
    )
    handler.attempt = 1100

    assert handler.get_backoff() == 86400.0


# Float backoff factors work in practice although the signature says int, so they stay supported.


def _policy(factor: float, base: float = 0.1, cap: float = 5, **kwargs: float) -> RetryPolicy:
    return RetryPolicy(
        base_backoff_in_seconds=base,
        backoff_factor=cast(int, factor),
        max_backoff=cap,
        **kwargs,  # type: ignore[arg-type]
    )


def _backoff_at(policy: RetryPolicy, attempt: int) -> float:
    handler = RetryHandler(policy)
    handler.attempt = attempt
    return handler.get_backoff()


@pytest.mark.parametrize('factor', [2.0, 1.5, 3.0, 10.0, 1.1])
def test_get_backoff_float_factor_values_below_the_cap_are_unchanged(factor: float) -> None:
    policy = _policy(factor, base=0.001, cap=86400.0)

    for attempt in range(0, 200):
        assert _backoff_at(policy, attempt) == min(0.001 * factor**attempt, 86400.0)


@pytest.mark.parametrize('factor', [2.0, 1.5, 3.0, 10.0])
def test_get_backoff_float_factor_default_policy_sequence(factor: float) -> None:
    handler = RetryHandler(_policy(factor))

    assert [handler.get_backoff() for _ in range(10)] == [
        min(0.1 * factor**attempt, 5) for attempt in range(10)
    ]


def test_get_backoff_integral_float_factor_matches_int_factor() -> None:
    for attempt in [0, 1, 5, 6, 50, 1023, 1024, 1100, 5000]:
        assert _backoff_at(_policy(2.0), attempt) == _backoff_at(RetryPolicy(), attempt)


@pytest.mark.parametrize('factor', [2.0, 1.5, 1.1, 10.0, 2, 3])
@pytest.mark.parametrize('attempt', [1800, 5000, 100_000, 10_000_000])
def test_get_backoff_capped_for_large_attempts_with_int_and_float_factors(
    factor: float, attempt: int
) -> None:
    assert _backoff_at(_policy(factor), attempt) == 5.0


@pytest.mark.parametrize('factor', [2, 2.0, 1.5, 10, 10.0])
def test_get_backoff_large_attempt_stays_within_allocation_budget(factor: float) -> None:
    handler = RetryHandler(_policy(factor))
    handler.attempt = 10_000_000

    backoff, allocated = _peak_allocation_of_get_backoff(handler)

    assert backoff == 5.0
    assert allocated < _ALLOCATION_BUDGET_BYTES


@pytest.mark.parametrize('factor', [2, 2.0, 1.5, 10.0])
@pytest.mark.parametrize('base', [0, 0.0])
@pytest.mark.parametrize('attempt', [0, 1100, 1800, 10_000_000])
def test_get_backoff_zero_base_is_zero_for_int_and_float_factors(
    factor: float, base: float, attempt: int
) -> None:
    assert _backoff_at(_policy(factor, base=base), attempt) == 0.0


@pytest.mark.parametrize(
    ('factor', 'attempt'),
    [(2, 1024), (2.0, 1024), (2.0, 1030), (1.5, 1760), (10, 310), (10.0, 310)],
)
def test_get_backoff_tiny_base_scaled_exactly_when_power_exceeds_float_range(
    factor: float, attempt: int
) -> None:
    policy = _policy(factor, base=1e-310, cap=86400.0)
    expected = float(Fraction(1e-310) * Fraction(factor) ** attempt)

    backoff = _backoff_at(policy, attempt)

    assert 0 < expected < 86400.0
    assert backoff == expected


def test_get_backoff_tiny_base_integral_float_factor_matches_ldexp() -> None:
    assert _backoff_at(_policy(2.0, base=1e-310, cap=86400.0), 1024) == math.ldexp(
        1e-310, 1024
    )


def test_get_backoff_tiny_base_is_capped_once_scaled_delay_exceeds_the_cap() -> None:
    for factor in (2, 2.0, 1.5):
        assert _backoff_at(_policy(factor, base=1e-310, cap=86400.0), 5000) == 86400.0


def test_get_backoff_factor_close_to_one_with_tiny_base_is_bounded_and_close() -> None:
    # 1.0000001 ** attempt only exceeds the float range near attempt 7e9, where an exact
    # rational power would need gigabytes. The delay is then computed in floating point.
    factor, base, attempt = 1.0000001, 5e-324, 7_400_000_000
    with localcontext() as ctx:
        ctx.prec = 60
        expected = float(Decimal(base) * (Decimal(factor).ln() * attempt).exp())
    handler = RetryHandler(_policy(factor, base=base, cap=86400.0))
    handler.attempt = attempt

    backoff, allocated = _peak_allocation_of_get_backoff(handler)

    assert 0 < expected < 86400.0
    assert backoff == pytest.approx(expected, rel=1e-6)
    assert allocated < _ALLOCATION_BUDGET_BYTES


@pytest.mark.parametrize('factor', [1, 1.0])
def test_get_backoff_factor_one_stays_at_the_base(factor: float) -> None:
    for attempt in (0, 1, 1100, 10_000_000):
        assert _backoff_at(_policy(factor), attempt) == 0.1


@pytest.mark.parametrize('factor', [0.5, 0.0, 0])
def test_get_backoff_factor_below_one_decays_and_does_not_raise(factor: float) -> None:
    policy = _policy(factor)

    assert _backoff_at(policy, 0) == 0.1
    assert _backoff_at(policy, 3) == min(0.1 * factor**3, 5)
    assert _backoff_at(policy, 10_000_000) == 0.0
