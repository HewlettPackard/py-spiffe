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

import threading
import time

import pytest

from testutils.utils import run_with_time_limit


def test_returns_the_value() -> None:
    assert run_with_time_limit(lambda: 'value') == 'value'


def test_raises_the_exception_with_its_cause() -> None:
    cause = TypeError('cause')
    error = ValueError('error')

    def call() -> None:
        raise error from cause

    with pytest.raises(ValueError) as raised:
        run_with_time_limit(call)

    assert raised.value is error
    assert raised.value.__cause__ is cause


def test_blocked_call_ends_as_timeout() -> None:
    release = threading.Event()
    start = time.monotonic()
    try:
        with pytest.raises(TimeoutError, match='call still running after 0.05 seconds'):
            run_with_time_limit(release.wait, seconds=0.05)
        assert time.monotonic() - start < 1
    finally:
        release.set()
