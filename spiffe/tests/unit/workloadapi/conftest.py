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

import sys
import threading
import traceback
from collections.abc import Iterator

import pytest

import spiffe


@pytest.fixture(autouse=True)
def _no_watcher_left_running() -> Iterator[None]:
    """Fails a test that leaves a thread running SDK code, such as the watcher of an open source."""
    before = set(threading.enumerate())
    yield
    for thread in set(threading.enumerate()) - before:
        stack = traceback.extract_stack(sys._current_frames().get(thread.ident or 0))
        if any(frame.filename.startswith(spiffe.__path__[0]) for frame in stack):
            thread.join(5)
            assert not thread.is_alive(), f'the test left {thread.name} running'
