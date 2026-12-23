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

"""A Workload API server in the test process."""

import json
import os
import tempfile
import threading
from collections.abc import Iterator, Mapping
from concurrent import futures
from contextlib import contextmanager
from unittest.mock import patch

import grpc

from spiffe._proto import workload_pb2, workload_pb2_grpc
from testutils.jwt import TEST_JWK, generate_test_jwt_token

WORKLOAD_ID = 'spiffe://example.org/workload'
JWT_BUNDLES = {'spiffe://example.org': json.dumps({'keys': [TEST_JWK]}).encode()}


class _WorkloadApi(workload_pb2_grpc.SpiffeWorkloadAPIServicer):
    def __init__(
        self, x509: workload_pb2.X509SVIDResponse, jwt_bundles: Mapping[str, bytes]
    ) -> None:
        self._x509 = x509
        self._jwt_bundles = jwt_bundles

    def FetchX509SVID(self, request, context):
        yield self._x509
        _wait_until_cancelled(context)

    def FetchJWTBundles(self, request, context):
        yield workload_pb2.JWTBundlesResponse(bundles=self._jwt_bundles)
        _wait_until_cancelled(context)

    def FetchJWTSVID(self, request, context):
        token = generate_test_jwt_token(spiffe_id=WORKLOAD_ID, audience=set(request.audience))
        svid = workload_pb2.JWTSVID(spiffe_id=WORKLOAD_ID, svid=token)
        return workload_pb2.JWTSVIDResponse(svids=[svid])


def _wait_until_cancelled(context: grpc.ServicerContext) -> None:
    done = threading.Event()
    if context.add_callback(done.set):
        done.wait(60)


@contextmanager
def workload_api(
    x509: workload_pb2.X509SVIDResponse | None = None,
    jwt_bundles: Mapping[str, bytes] = JWT_BUNDLES,
) -> Iterator[None]:
    """Runs the server and sets SPIFFE_ENDPOINT_SOCKET to its address.

    It issues JWT-SVIDs for WORKLOAD_ID with the requested audience, which validate against
    JWT_BUNDLES.
    """
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    workload_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(
        _WorkloadApi(x509 or workload_pb2.X509SVIDResponse(), jwt_bundles), server
    )
    # A short directory: Unix socket paths are limited to about 100 bytes.
    with tempfile.TemporaryDirectory(prefix='spiffe') as directory:
        address = f'unix:{directory}/agent.sock'
        server.add_insecure_port(address)
        server.start()
        try:
            with patch.dict(os.environ, SPIFFE_ENDPOINT_SOCKET=address):
                yield
        finally:
            server.stop(grace=None)
