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

# Runs bursts of back-to-back source updates against a server that clients handshake
# with from several threads. It runs in its own process because a memory fault in
# OpenSSL would end the process, and a test must report that as a failure.
#
# usage: race_runner.py <listen|adapter-server> <client_threads> <seconds> [fault]
#
# It fails, with a reason, if a handshake fails (the first error is reported), if a
# client thread does not finish, or if the clients never saw more than one leaf
# certificate: updates that the endpoint never published prove nothing.
#
# fault (to test the runner itself):
#   hang   one client thread blocks for ever after its first handshake
#   stale  the endpoint ignores every update and keeps its first context
#
# Prints "RESULT ok=<n> fail=<n> rotations=<n> leaves=<n>" and exits 0 only on success.

from __future__ import annotations

import faulthandler
import sys
import threading
import time
from typing import List, Optional, Set

from OpenSSL import SSL
from spiffe._proto import workload_pb2

from peer_harness import ScriptedSource, fetch_presented_chain, start_server, x509_response
from peer_pki import Leaf, authority, leaf
from spiffetls import SpiffeSSLContext

faulthandler.enable()

OWN_ID = "spiffe://race.test/server"
BURST = 40
JOIN_SECONDS = 5.0


def _ignore(*args: object, **kwargs: object) -> None:
    return None


def main() -> int:
    kind, client_threads, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
    fault = sys.argv[4] if len(sys.argv) > 4 else ""
    root = authority("race root", "spiffe://race.test")
    intermediate = authority("race intermediate", "spiffe://race.test", parent=root)
    leaves: List[Leaf] = [leaf(intermediate, [OWN_ID]) for _ in range(2)]

    def response(i: int) -> workload_pb2.X509SVIDResponse:
        return x509_response(leaves[i % 2], OWN_ID, [root])

    if fault == "stale":
        SSL.Connection.set_context = _ignore  # type: ignore[method-assign]
        SpiffeSSLContext._refresh = _ignore  # type: ignore[method-assign] # pyright: ignore[reportPrivateUsage]

    scripted = ScriptedSource(response(0))
    server = start_server(kind, scripted.source)
    stop = threading.Event()
    lock = threading.Lock()
    ok = 0
    failed = 0
    first_failure: Optional[str] = None
    seen: Set[bytes] = set()

    def client(index: int) -> None:
        nonlocal ok, failed, first_failure
        while not stop.is_set():
            try:
                chain = fetch_presented_chain(server.address, timeout=10)
            except Exception as err:
                with lock:
                    failed += 1
                    if first_failure is None:
                        first_failure = f"{type(err).__name__}: {err}"
                continue
            with lock:
                ok += 1
                seen.add(chain[0])
            if fault == "hang" and index == 0:
                threading.Event().wait()

    threads = [
        threading.Thread(target=client, args=(i,), daemon=True) for i in range(client_threads)
    ]
    for t in threads:
        t.start()

    rotations = 0
    deadline = time.monotonic() + seconds
    try:
        while time.monotonic() < deadline:
            # Queue a burst, then wait until every update of it has been applied.
            applied = threading.Event()
            count = [0]

            def tick() -> None:
                count[0] += 1
                if count[0] == BURST:
                    applied.set()

            scripted.source.subscribe_for_updates(tick)
            try:
                for _ in range(BURST):
                    rotations += 1
                    scripted.enqueue(response(rotations))
                if not applied.wait(30):
                    print("FAIL: an update burst was not applied", flush=True)
                    return 2
            finally:
                scripted.source.unsubscribe_for_updates(tick)
    finally:
        stop.set()
        join_deadline = time.monotonic() + JOIN_SECONDS
        for t in threads:
            t.join(max(join_deadline - time.monotonic(), 0))
        hung = [t for t in threads if t.is_alive()]
        if not hung:
            server.close()

    reasons: List[str] = []
    if failed:
        reasons.append(f"{failed} handshake(s) failed, the first: {first_failure}")
    if hung:
        reasons.append(f"{len(hung)} client thread(s) did not finish")
    if len(seen) < 2:
        reasons.append(f"the credentials never changed: the clients saw {len(seen)} leaf")
    if ok == 0:
        reasons.append("no handshake succeeded")
    print(f"RESULT ok={ok} fail={failed} rotations={rotations} leaves={len(seen)}", flush=True)
    for reason in reasons:
        print(f"FAIL: {reason}", flush=True)
    return 1 if reasons else 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    sys.exit(code)
