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

# An X509Source stores and returns the SVID and the bundles of one update together. These tests
# interrupt an update with reads, and a read with updates, wherever another thread could: at every
# bytecode instruction of x509_source.py that runs without the source's lock. They use one thread,
# so every run is the same.

import sys
from collections.abc import Callable
from types import FrameType
from typing import Any

from spiffe.workloadapi import x509_source
from spiffe.workloadapi.x509_source import X509Source

from .test_source_closure import _material, _new_update, _open


def _run_interrupted(
    source: X509Source, call: Callable[[], object], interrupt: Callable[[], object]
) -> None:
    """Runs call, and interrupt at each of its instructions that doesn't hold the lock."""
    events: set[str] = set()

    def trace(frame: FrameType, event: str, arg: object) -> Any:
        if frame.f_code.co_filename != x509_source.__file__:
            return None
        frame.f_trace_opcodes = True
        events.add(event)
        if not source._lock.locked():
            interrupt()  # not traced itself
        return trace

    this_frame = sys._getframe()
    previous = sys.gettrace(), this_frame.f_trace_opcodes
    # Python 3.12 sends opcode events for the first call only if a frame asks for them earlier.
    this_frame.f_trace_opcodes = True
    sys.settrace(trace)
    try:
        call()
    finally:
        sys.settrace(previous[0])
        this_frame.f_trace_opcodes = previous[1]
    assert 'opcode' in events


def _ids(held: object) -> list[int]:
    return [id(material) for material in _material(held)]


def test_update_interrupted_by_reads_is_never_torn() -> None:
    source, client = _open(X509Source)
    assert isinstance(source, X509Source)
    updates = [client.first_update, _new_update(X509Source)]
    reads: list[object] = []

    _run_interrupted(
        source,
        lambda: client.deliver(updates[1]),
        lambda: reads.append(source.get_x509_context()),
    )

    # The reads go from the first update to the second, with nothing in between.
    seen = [_ids(read) for read in reads]
    first, second = map(_ids, updates)
    assert first in seen and second in seen
    assert seen == [first] * seen.count(first) + [second] * seen.count(second)


def test_read_interrupted_by_updates_is_never_torn() -> None:
    source, client = _open(X509Source)
    assert isinstance(source, X509Source)
    updates = [client.first_update]
    reads: list[object] = []

    def update() -> None:
        updates.append(_new_update(X509Source))
        client.deliver(updates[-1])

    _run_interrupted(source, lambda: reads.append(source.get_x509_context()), update)

    assert len(updates) > 1
    assert _ids(reads[0]) in [_ids(update) for update in updates]
