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

from collections import deque
from collections.abc import Iterator
from typing import Callable, Generic, List, TypeVar
from unittest.mock import patch

import pytest
import datetime
import grpc
import threading
from pytest_mock import MockerFixture

from spiffe._proto import workload_pb2
from spiffe.bundle.jwt_bundle.jwt_bundle_set import JwtBundleSet
from spiffe.workloadapi.workload_api_client import (
    RetryHandler,
    RetryPolicy,
    StreamCancelHandler,
    WorkloadApiClient,
)
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.errors import ArgumentError
from spiffe.svid.errors import InvalidTokenError
from spiffe.workloadapi.errors import (
    FetchJwtSvidError,
    ValidateJwtSvidError,
    FetchJwtBundleError,
    WorkloadApiError,
)
from testutils.jwt import (
    generate_test_jwt_token,
    TEST_AUDIENCE,
    JWKS_1_EC_KEY,
    JWKS_2_EC_1_RSA_KEYS,
    JWKS_MISSING_KEY_ID,
)
from testutils.utils import (
    FakeCall,
    ResponseHolder,
    handle_success,
    handle_error,
    assert_error,
    unary_rpc,
)

_T = TypeVar('_T')


class _FakeStream(Generic[_T]):
    def __init__(
        self,
        responses: list[_T] | None = None,
        *,
        error: Exception | None = None,
        cancel_error: Exception | None = None,
        on_eof: Callable[[], None] | None = None,
    ) -> None:
        self._responses = iter(responses or [])
        self._error = error
        self._cancel_error = cancel_error
        self._on_eof = on_eof
        self.cancel_count = 0

    def __iter__(self) -> '_FakeStream[_T]':
        return self

    def __next__(self) -> _T:
        if self._error:
            raise self._error
        try:
            return next(self._responses)
        except StopIteration:
            if self._on_eof:
                on_eof = self._on_eof
                self._on_eof = None
                on_eof()
            raise

    def cancel(self) -> bool:
        self.cancel_count += 1
        if self._cancel_error:
            raise self._cancel_error
        return True


class _RecordingCancelHandler(StreamCancelHandler):
    def __init__(self) -> None:
        super().__init__()
        self.backoffs: list[float] = []

    def wait_cancelled(self, timeout: float) -> bool:
        self.backoffs.append(timeout)
        return self.is_cancelled()


@pytest.fixture
def client() -> WorkloadApiClient:
    with patch.object(WorkloadApiClient, '_check_spiffe_socket_exists') as mock_check:
        mock_check.return_value = None
        client_instance = WorkloadApiClient('unix:///dummy.path')
    return client_instance


def test_fetch_jwt_svid_aud_sub(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    spiffe_id = SpiffeId('spiffe://test.com/my_service')
    jwt_svid = generate_test_jwt_token(spiffe_id=str(spiffe_id))

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(
                    spiffe_id=str(spiffe_id),
                    svid=jwt_svid,
                )
            ]
        )
    )

    svid = client.fetch_jwt_svid(audience=TEST_AUDIENCE, subject=spiffe_id)
    utc_time = datetime.datetime.now(datetime.timezone.utc).timestamp()
    assert svid._spiffe_id == spiffe_id
    assert svid._token == jwt_svid
    assert svid.audience == TEST_AUDIENCE
    assert int(svid._expiry) > utc_time


def test_fetch_jwt_svid_aud(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(spiffe_id=spiffe_id)

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(
                    svid=jwt_svid,
                )
            ]
        )
    )

    svid = client.fetch_jwt_svid(audience=TEST_AUDIENCE)
    utc_time = datetime.datetime.now(datetime.timezone.utc).timestamp()
    assert svid._spiffe_id == SpiffeId(spiffe_id)
    assert svid._token == jwt_svid
    assert svid.audience == TEST_AUDIENCE
    assert int(svid._expiry) > utc_time


def test_fetch_jwt_svids(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(spiffe_id=spiffe_id)
    spiffe_id2 = 'spiffe://test.com/my_service2'
    jwt_svid2 = generate_test_jwt_token(spiffe_id=spiffe_id2)

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(
                    svid=jwt_svid,
                ),
                workload_pb2.JWTSVID(
                    svid=jwt_svid2,
                ),
            ]
        )
    )

    svids = client.fetch_jwt_svids(audience=TEST_AUDIENCE)
    utc_time = datetime.datetime.now(datetime.timezone.utc).timestamp()

    svid = svids[0]
    assert svid._spiffe_id == SpiffeId(spiffe_id)
    assert svid._token == jwt_svid
    assert svid.audience == TEST_AUDIENCE
    assert int(svid._expiry) > utc_time

    svid = svids[1]
    assert svid._spiffe_id == SpiffeId(spiffe_id2)
    assert svid._token == jwt_svid2
    assert svid.audience == TEST_AUDIENCE
    assert int(svid._expiry) > utc_time


def test_fetch_jwt_svid_propagates_hint(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    jwt_svid = generate_test_jwt_token(spiffe_id='spiffe://test.com/my_service')

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[workload_pb2.JWTSVID(svid=jwt_svid, hint='external')]
        )
    )

    svid = client.fetch_jwt_svid(audience=TEST_AUDIENCE)

    assert svid.hint == 'external'


def test_fetch_jwt_svids_propagates_hints(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    jwt_svid = generate_test_jwt_token(spiffe_id='spiffe://test.com/my_service')
    jwt_svid2 = generate_test_jwt_token(spiffe_id='spiffe://test.com/my_service2')

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(svid=jwt_svid, hint='internal'),
                workload_pb2.JWTSVID(svid=jwt_svid2),
            ]
        )
    )

    svids = client.fetch_jwt_svids(audience=TEST_AUDIENCE)

    assert [svid.hint for svid in svids] == ['internal', '']


def test_fetch_jwt_svids_keeps_first_svid_per_hint_and_all_without_hint(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    tokens = [
        generate_test_jwt_token(spiffe_id=f'spiffe://test.com/service{i}') for i in range(4)
    ]

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(svid=tokens[0], hint='internal'),
                workload_pb2.JWTSVID(svid=tokens[1], hint='internal'),
                workload_pb2.JWTSVID(svid=tokens[2]),
                workload_pb2.JWTSVID(svid=tokens[3]),
            ]
        )
    )

    svids = client.fetch_jwt_svids(audience=TEST_AUDIENCE)

    assert [(svid.token, svid.hint) for svid in svids] == [
        (tokens[0], 'internal'),
        (tokens[2], ''),
        (tokens[3], ''),
    ]


def test_fetch_jwt_svids_skips_duplicate_hint_before_parsing(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    jwt_svid = generate_test_jwt_token(spiffe_id='spiffe://test.com/my_service')

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(svid=jwt_svid, hint='internal'),
                workload_pb2.JWTSVID(svid='not-a-jwt', hint='internal'),
            ]
        )
    )

    svids = client.fetch_jwt_svids(audience=TEST_AUDIENCE)

    assert [svid.token for svid in svids] == [jwt_svid]


def test_validate_jwt_svid_has_no_hint(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    audience = 'spire'
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(audience={audience}, spiffe_id=spiffe_id)
    client._spiffe_workload_api_stub.ValidateJWTSVID = unary_rpc(
        workload_pb2.ValidateJWTSVIDResponse(spiffe_id=spiffe_id)
    )

    svid = client.validate_jwt_svid(token=jwt_svid, audience=audience)

    assert svid.hint == ''


@pytest.fixture
def client_with_default_timeout() -> WorkloadApiClient:
    with patch.object(WorkloadApiClient, '_check_spiffe_socket_exists') as mock_check:
        mock_check.return_value = None
        client_instance = WorkloadApiClient('unix:///dummy.path', default_timeout=7.5)
    return client_instance


def test_fetch_jwt_svid_per_call_timeout_passed_to_stub(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(spiffe_id=spiffe_id)
    stub = unary_rpc(workload_pb2.JWTSVIDResponse(svids=[workload_pb2.JWTSVID(svid=jwt_svid)]))
    client._spiffe_workload_api_stub.FetchJWTSVID = stub

    client.fetch_jwt_svid(audience=TEST_AUDIENCE, timeout=3.0)

    assert stub.future.call_args.kwargs['timeout'] == 3.0


def test_fetch_jwt_svid_uses_default_timeout(
    mocker: MockerFixture, client_with_default_timeout: WorkloadApiClient
) -> None:
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(spiffe_id=spiffe_id)
    stub = unary_rpc(workload_pb2.JWTSVIDResponse(svids=[workload_pb2.JWTSVID(svid=jwt_svid)]))
    client_with_default_timeout._spiffe_workload_api_stub.FetchJWTSVID = stub

    client_with_default_timeout.fetch_jwt_svid(audience=TEST_AUDIENCE)

    assert stub.future.call_args.kwargs['timeout'] == 7.5


def test_fetch_jwt_svid_per_call_timeout_overrides_default(
    mocker: MockerFixture, client_with_default_timeout: WorkloadApiClient
) -> None:
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(spiffe_id=spiffe_id)
    stub = unary_rpc(workload_pb2.JWTSVIDResponse(svids=[workload_pb2.JWTSVID(svid=jwt_svid)]))
    client_with_default_timeout._spiffe_workload_api_stub.FetchJWTSVID = stub

    client_with_default_timeout.fetch_jwt_svid(audience=TEST_AUDIENCE, timeout=1.0)

    assert stub.future.call_args.kwargs['timeout'] == 1.0


def test_fetch_jwt_svid_no_timeout_defaults_to_none(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(spiffe_id=spiffe_id)
    stub = unary_rpc(workload_pb2.JWTSVIDResponse(svids=[workload_pb2.JWTSVID(svid=jwt_svid)]))
    client._spiffe_workload_api_stub.FetchJWTSVID = stub

    client.fetch_jwt_svid(audience=TEST_AUDIENCE)

    assert stub.future.call_args.kwargs['timeout'] is None


def test_validate_jwt_svid_timeout_passed_to_stub(
    mocker: MockerFixture, client_with_default_timeout: WorkloadApiClient
) -> None:
    audience = 'spire'
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(audience={audience}, spiffe_id=spiffe_id)
    stub = unary_rpc(workload_pb2.ValidateJWTSVIDResponse(spiffe_id=spiffe_id))
    client_with_default_timeout._spiffe_workload_api_stub.ValidateJWTSVID = stub

    client_with_default_timeout.validate_jwt_svid(token=jwt_svid, audience=audience)
    assert stub.future.call_args.kwargs['timeout'] == 7.5

    client_with_default_timeout.validate_jwt_svid(
        token=jwt_svid, audience=audience, timeout=2.0
    )
    assert stub.future.call_args.kwargs['timeout'] == 2.0


def test_validate_jwt_svid_deadline_exceeded_surfaced(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    jwt_svid = generate_test_jwt_token()
    grpc_error = FakeCall()
    grpc_error._code = grpc.StatusCode.DEADLINE_EXCEEDED
    client._spiffe_workload_api_stub.ValidateJWTSVID = unary_rpc(error=grpc_error)

    with pytest.raises(ValidateJwtSvidError) as exception:
        client.validate_jwt_svid(token=jwt_svid, audience='audience', timeout=0.001)

    assert 'StatusCode.DEADLINE_EXCEEDED' in str(exception.value)


def test_fetch_jwt_svid_no_audience(client: WorkloadApiClient) -> None:
    with pytest.raises(ArgumentError) as exception:
        client.fetch_jwt_svid(audience=set())

    assert str(exception.value) == 'Parameter audiences cannot be empty'


def test_fetch_jwt_svid_fetch_error(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(error=Exception('Mocked Error'))

    with pytest.raises(FetchJwtSvidError) as exception:
        client.fetch_jwt_svid(audience=TEST_AUDIENCE)

    assert str(exception.value) == 'Error fetching JWT SVID: Mocked Error'


def test_fetch_jwt_svid_wrong_token(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    jwt_svid = generate_test_jwt_token(spiffe_id='')

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(
                    svid=jwt_svid,
                )
            ]
        )
    )
    with pytest.raises(FetchJwtSvidError) as exception:
        client.fetch_jwt_svid(audience=TEST_AUDIENCE)

    assert str(exception.value) == 'Error fetching JWT SVID: Missing required claim: sub'


def test_fetch_jwt_svid_padded_token(client: WorkloadApiClient) -> None:
    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[workload_pb2.JWTSVID(svid=generate_test_jwt_token() + '==')]
        )
    )

    with pytest.raises(FetchJwtSvidError) as exception:
        client.fetch_jwt_svid(audience=TEST_AUDIENCE)

    assert isinstance(exception.value.__cause__, InvalidTokenError)


def test_fetch_jwt_svid_no_token_returned(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(svids=[])
    )
    with pytest.raises(FetchJwtSvidError) as exception:
        client.fetch_jwt_svid(audience=TEST_AUDIENCE)

    assert str(exception.value) == 'Error fetching JWT SVID: JWT SVID response is empty'


def test_fetch_jwt_bundles(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    bundles = {'example.org': JWKS_1_EC_KEY, 'domain.test': JWKS_2_EC_1_RSA_KEYS}

    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        return_value=iter(
            [
                workload_pb2.JWTBundlesResponse(
                    bundles=bundles,
                ),
            ]
        )
    )

    jwt_bundle_set = client.fetch_jwt_bundles()

    jwt_bundle = jwt_bundle_set.get_bundle_for_trust_domain(TrustDomain('example.org'))
    assert jwt_bundle
    assert len(jwt_bundle.jwt_authorities) == 1

    federated_jwt_bundle = jwt_bundle_set.get_bundle_for_trust_domain(
        TrustDomain('domain.test')
    )
    assert federated_jwt_bundle
    assert len(federated_jwt_bundle.jwt_authorities) == 3


def test_fetch_jwt_bundles_success_cancels_response_stream(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    bundles = {'example.org': JWKS_1_EC_KEY}
    stream = _FakeStream([workload_pb2.JWTBundlesResponse(bundles=bundles)])
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(return_value=stream)

    jwt_bundle_set = client.fetch_jwt_bundles()

    assert jwt_bundle_set.get_bundle_for_trust_domain(TrustDomain('example.org')) is not None
    assert stream.cancel_count == 1


def test_fetch_jwt_bundles_empty_response_cancels_response_stream(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    stream = _FakeStream([workload_pb2.JWTBundlesResponse(bundles={})])
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(return_value=stream)

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    assert str(exc_info.value) == 'Error fetching JWT Bundle: JWT Bundles response is empty'
    assert stream.cancel_count == 1


def test_fetch_jwt_bundles_invalid_response_cancels_response_stream(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    stream: _FakeStream[workload_pb2.JWTBundlesResponse] = _FakeStream([])
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(return_value=stream)

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    assert str(exc_info.value) == 'Error fetching JWT Bundle: JWT Bundles response is invalid'
    assert stream.cancel_count == 1


def test_fetch_jwt_bundles_exception_cancels_response_stream_without_masking_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    stream: _FakeStream[workload_pb2.JWTBundlesResponse] = _FakeStream(
        error=Exception('stream failed'),
        cancel_error=Exception('cancel failed'),
    )
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(return_value=stream)

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    assert str(exc_info.value) == 'Error fetching JWT Bundle: stream failed'
    assert stream.cancel_count == 1


def test_fetch_jwt_bundles_empty_response(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        return_value=iter(
            [
                workload_pb2.JWTBundlesResponse(
                    bundles={},
                ),
            ]
        )
    )

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    assert str(exc_info.value) == 'Error fetching JWT Bundle: JWT Bundles response is empty'


def test_fetch_jwt_bundles_error_parsing_jwks(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    bundles = {'example.org': JWKS_1_EC_KEY, 'domain.test': JWKS_MISSING_KEY_ID}

    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        return_value=iter(
            [
                workload_pb2.JWTBundlesResponse(
                    bundles=bundles,
                ),
            ]
        )
    )

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    assert (
        str(exc_info.value)
        == 'Error fetching JWT Bundle: Error parsing JWT bundle: Error adding authority '
        'from JWKS: "keyID" cannot be empty'
    )


def test_fetch_jwt_bundles_raise_grpc_call(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(side_effect=FakeCall())

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    msg = str(exc_info.value)
    assert 'Error fetching JWT Bundle' in msg
    assert 'Could not process response from the Workload API' in msg
    assert 'Error details from Workload API' in msg
    assert 'StatusCode.UNKNOWN' in msg


def test_fetch_jwt_bundles_raise_grpc_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=grpc.RpcError('Mocked gRPC error')
    )

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    assert (
        str(exc_info.value)
        == 'Error fetching JWT Bundle: Could not process response from the Workload API'
    )


def test_fetch_jwt_bundles_raise_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=Exception('Mocked error')
    )

    with pytest.raises(FetchJwtBundleError) as exc_info:
        client.fetch_jwt_bundles()

    assert str(exc_info.value) == 'Error fetching JWT Bundle: Mocked error'


def test_validate_jwt_svid(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    audience = 'spire'
    spiffe_id = 'spiffe://test.com/my_service'
    jwt_svid = generate_test_jwt_token(audience={audience}, spiffe_id=spiffe_id)

    client._spiffe_workload_api_stub.ValidateJWTSVID = unary_rpc(
        workload_pb2.ValidateJWTSVIDResponse(
            spiffe_id=spiffe_id,
        )
    )

    svid = client.validate_jwt_svid(token=jwt_svid, audience=audience)

    assert svid.spiffe_id == SpiffeId(spiffe_id)
    assert svid.token == jwt_svid
    assert svid.audience == {audience}


@pytest.mark.parametrize(
    'test_input_token, test_input_audience, expected',
    [
        ('', 'audience', 'Token cannot be empty'),
        ('token', '', 'Audience cannot be empty'),
    ],
)
def test_validate_jwt_svid_invalid_input(
    test_input_token: str,
    test_input_audience: str,
    expected: str,
    client: WorkloadApiClient,
) -> None:
    with pytest.raises(ArgumentError) as exception:
        client.validate_jwt_svid(
            token=test_input_token,
            audience=test_input_audience,
        )

    assert str(exception.value) == expected


def test_validate_jwt_svid_raise_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    jwt_svid = generate_test_jwt_token()

    client._spiffe_workload_api_stub.ValidateJWTSVID = unary_rpc(
        error=Exception('Mocked error')
    )

    with pytest.raises(ValidateJwtSvidError) as exception:
        client.validate_jwt_svid(token=jwt_svid, audience='audience')

    assert str(exception.value) == 'JWT SVID is not valid: Mocked error'


def test_stream_jwt_bundles_success(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    # Setup the mock responses
    jwt_bundles = {'example.org': JWKS_1_EC_KEY, 'domain.prod': JWKS_2_EC_1_RSA_KEYS}
    jwt_bundles_2 = {'domain.dev': JWKS_1_EC_KEY}

    # Configure the mock for FetchJWTBundles
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        return_value=_FakeStream(
            [
                workload_pb2.JWTBundlesResponse(bundles=jwt_bundles),
                workload_pb2.JWTBundlesResponse(bundles=jwt_bundles_2),
            ]
        )
    )

    update_event = threading.Event()
    cancel_handler_ready = threading.Event()
    responses: deque[JwtBundleSet] = deque()
    response_count = 0
    cancel_handler: StreamCancelHandler | None = None

    def on_success_handler(response: JwtBundleSet) -> None:
        nonlocal response_count
        response_count += 1
        responses.append(response)
        update_event.set()  # Signal that a new response is available
        if response_count == 2:
            assert cancel_handler_ready.wait(timeout=5)
            assert cancel_handler is not None
            cancel_handler.cancel()

    def on_error_handler(error: Exception) -> None:
        print(f"Error: {error}")
        update_event.set()

    # Start streaming
    cancel_handler = client.stream_jwt_bundles(
        on_success=on_success_handler,
        on_error=on_error_handler,
    )
    cancel_handler_ready.set()

    # Wait for the first update
    update_event.wait(timeout=5)
    update_event.clear()  # Reset the event for the next update
    assert responses, "No response received for the first update"
    # Process and assert the first response
    first_response = responses.popleft()
    jwt_bundle_1 = first_response.get_bundle_for_trust_domain(TrustDomain('example.org'))
    assert jwt_bundle_1
    assert len(jwt_bundle_1.jwt_authorities) == 1

    jwt_bundle_2 = first_response.get_bundle_for_trust_domain(TrustDomain('domain.prod'))
    assert jwt_bundle_2
    assert len(jwt_bundle_2.jwt_authorities) == 3

    # Wait for the second update
    update_event.wait(timeout=1)
    assert len(responses) == 1, "Expected one more response"
    second_response = responses.popleft()
    jwt_bundle = second_response.get_bundle_for_trust_domain(TrustDomain('domain.dev'))
    assert jwt_bundle
    assert len(jwt_bundle.jwt_authorities) == 1


def delayed_responses(
    responses: List[workload_pb2.JWTBundlesResponse],
) -> Iterator[workload_pb2.JWTBundlesResponse]:
    """Yields responses with an artificial delay, but without using sleep to avoid slowing down tests."""
    for res in responses:
        yield res  # Assuming this delay simulates asynchronous behavior well enough for the test.


def _jwt_stream_response(
    bundles: dict[str, bytes] | None = None,
) -> workload_pb2.JWTBundlesResponse:
    return workload_pb2.JWTBundlesResponse(bundles=bundles or {'example.org': JWKS_1_EC_KEY})


def test_stream_jwt_bundles_reconnects_after_eof_and_delivers_rotated_update(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    fetch_jwt_bundles = mocker.Mock(
        side_effect=[
            _FakeStream([_jwt_stream_response()]),
            _FakeStream([_jwt_stream_response({'domain.dev': JWKS_2_EC_1_RSA_KEYS})]),
        ]
    )
    client._spiffe_workload_api_stub.FetchJWTBundles = fetch_jwt_bundles
    cancel_handler = StreamCancelHandler()
    responses: list[JwtBundleSet] = []
    errors: list[Exception] = []

    def on_success(response: JwtBundleSet) -> None:
        responses.append(response)
        if len(responses) == 2:
            cancel_handler.cancel()

    client._watch_jwt_bundles_updates(
        cancel_handler,
        RetryHandler(RetryPolicy(base_backoff_in_seconds=0)),
        on_success,
        errors.append,
    )

    assert responses[0].get_bundle_for_trust_domain(TrustDomain('example.org'))
    assert responses[1].get_bundle_for_trust_domain(TrustDomain('domain.dev'))
    assert errors == []
    assert fetch_jwt_bundles.call_count == 2


def test_stream_jwt_bundles_cancellation_during_iteration_is_silent(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    fetch_jwt_bundles = mocker.Mock(
        return_value=_FakeStream(
            [
                _jwt_stream_response(),
                _jwt_stream_response({'domain.dev': JWKS_1_EC_KEY}),
            ]
        )
    )
    client._spiffe_workload_api_stub.FetchJWTBundles = fetch_jwt_bundles
    cancel_handler = StreamCancelHandler()
    responses: list[JwtBundleSet] = []
    errors: list[Exception] = []

    def on_success(response: JwtBundleSet) -> None:
        responses.append(response)
        cancel_handler.cancel()

    client._watch_jwt_bundles_updates(
        cancel_handler,
        RetryHandler(RetryPolicy(base_backoff_in_seconds=0)),
        on_success,
        errors.append,
    )

    assert len(responses) == 1
    assert errors == []
    assert fetch_jwt_bundles.call_count == 1


def test_stream_jwt_bundles_cancellation_at_eof_is_silent(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    cancel_handler = StreamCancelHandler()
    stream = _FakeStream([_jwt_stream_response()], on_eof=cancel_handler.cancel)
    fetch_jwt_bundles = mocker.Mock(return_value=stream)
    client._spiffe_workload_api_stub.FetchJWTBundles = fetch_jwt_bundles
    errors: list[Exception] = []

    client._watch_jwt_bundles_updates(
        cancel_handler,
        RetryHandler(RetryPolicy(base_backoff_in_seconds=0)),
        lambda _: None,
        errors.append,
    )

    assert errors == []
    assert fetch_jwt_bundles.call_count == 1


def test_stream_jwt_bundles_retry_state_resets_only_after_delivered_update(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    fetch_jwt_bundles = mocker.Mock(
        side_effect=[
            _FakeStream(),
            _FakeStream(),
            _FakeStream([_jwt_stream_response()]),
            _FakeStream([_jwt_stream_response({'domain.dev': JWKS_1_EC_KEY})]),
        ]
    )
    client._spiffe_workload_api_stub.FetchJWTBundles = fetch_jwt_bundles
    cancel_handler = _RecordingCancelHandler()
    responses: list[JwtBundleSet] = []
    errors: list[Exception] = []

    def on_success(response: JwtBundleSet) -> None:
        responses.append(response)
        if len(responses) == 2:
            cancel_handler.cancel()

    client._watch_jwt_bundles_updates(
        cancel_handler,
        RetryHandler(
            RetryPolicy(
                max_retries=3,
                base_backoff_in_seconds=1,
                backoff_factor=2,
                max_backoff=10,
            )
        ),
        on_success,
        errors.append,
    )

    assert errors == []
    assert cancel_handler.backoffs == [1, 2, 1]
    assert fetch_jwt_bundles.call_count == 4


def test_stream_jwt_bundles_eof_without_retry_reports_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    fetch_jwt_bundles = mocker.Mock(return_value=_FakeStream())
    client._spiffe_workload_api_stub.FetchJWTBundles = fetch_jwt_bundles
    errors: list[Exception] = []

    client._watch_jwt_bundles_updates(
        StreamCancelHandler(), None, lambda _: pytest.fail('unexpected update'), errors.append
    )

    assert len(errors) == 1
    assert isinstance(errors[0], WorkloadApiError)
    assert str(errors[0]) == 'Workload API stream ended unexpectedly'
    assert fetch_jwt_bundles.call_count == 1


def test_stream_jwt_bundles_retry_on_grpc_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    grpc_error = FakeCall()
    jwt_bundles = {'example.org': JWKS_1_EC_KEY, 'domain.prod': JWKS_2_EC_1_RSA_KEYS}

    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=[
            grpc_error,
            delayed_responses([workload_pb2.JWTBundlesResponse(bundles=jwt_bundles)]),
        ]
    )

    expected_error = FetchJwtBundleError(grpc_error.details())
    event = threading.Event()
    cancel_handler_ready = threading.Event()
    response_holder = ResponseHolder[JwtBundleSet]()
    cancel_handler: StreamCancelHandler | None = None

    def on_success(response: JwtBundleSet) -> None:
        handle_success(response, response_holder, event)
        assert cancel_handler_ready.wait(timeout=5)
        assert cancel_handler is not None
        cancel_handler.cancel()

    cancel_handler = client.stream_jwt_bundles(
        on_success=on_success,
        on_error=lambda e: assert_error(e, expected_error),
    )
    cancel_handler_ready.set()

    event.wait(timeout=5)

    assert response_holder.error is None
    assert response_holder.success is not None
    jwt_bundle_set = response_holder.success
    jwt_bundle_1 = jwt_bundle_set.get_bundle_for_trust_domain(TrustDomain('example.org'))
    assert jwt_bundle_1
    assert len(jwt_bundle_1.jwt_authorities) == 1

    jwt_bundle_2 = jwt_bundle_set.get_bundle_for_trust_domain(TrustDomain('domain.prod'))
    assert jwt_bundle_2
    assert len(jwt_bundle_2.jwt_authorities) == 3


def test_stream_jwt_bundles_no_retry_on_grpc_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    grpc_error = FakeCall()
    grpc_error._code = grpc.StatusCode.INVALID_ARGUMENT

    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=[
            grpc_error,
        ]
    )

    expected_error = WorkloadApiError(f"gRPC error: {grpc_error._code}")
    event = threading.Event()
    response_holder = ResponseHolder[JwtBundleSet]()

    client.stream_jwt_bundles(
        on_success=lambda r: handle_success(r, response_holder, event),
        on_error=lambda e: handle_error(e, response_holder, event),
    )

    event.wait(5)

    assert response_holder.success is None
    assert response_holder.error is not None
    assert_error(response_holder.error, expected_error)


def test_stream_jwt_bundles_no_retry_on_grpc_error_no_call(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    grpc_error = FakeCall()
    grpc_error._code = grpc.StatusCode.INVALID_ARGUMENT

    mock_error_iter = mocker.MagicMock()
    mock_error_iter.__iter__.side_effect = grpc_error

    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        return_value=mock_error_iter
    )

    done = threading.Event()
    expected_error = WorkloadApiError(f"gRPC error: {grpc.StatusCode.INVALID_ARGUMENT}")

    response_holder = ResponseHolder[JwtBundleSet]()

    client.stream_jwt_bundles(
        lambda r: handle_success(r, response_holder, done),
        lambda e: handle_error(e, response_holder, done),
        True,
    )

    done.wait(5)  # add timeout to prevent test from hanging

    assert not response_holder.success
    assert str(response_holder.error) == str(expected_error)


def test_stream_jwt_bundles_no_retry_on_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    thrown_error = Exception('Some Error')

    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=thrown_error,
    )

    event = threading.Event()
    response_holder = ResponseHolder[JwtBundleSet]()

    client.stream_jwt_bundles(
        on_success=lambda r: handle_success(r, response_holder, event),
        on_error=lambda e: handle_error(e, response_holder, event),
    )

    event.wait(3)  # add timeout to prevent test from hanging

    assert response_holder.success is None
    assert response_holder.error is not None
    assert_error(response_holder.error, thrown_error)


class _RaisingBackoffRetryHandler(RetryHandler):
    def get_backoff(self) -> float:
        raise RuntimeError('backoff failed')


class _CancelOnWaitHandler(_RecordingCancelHandler):
    def wait_cancelled(self, timeout: float) -> bool:
        self.backoffs.append(timeout)
        self.cancel()
        return True


def _run_watcher_in_thread(
    target: Callable[[], None],
) -> tuple[threading.Thread, list[BaseException]]:
    escaped: list[BaseException] = []

    def run() -> None:
        try:
            target()
        except BaseException as err:  # the watcher must not let anything escape
            escaped.append(err)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, escaped


def _retryable_grpc_error() -> FakeCall:
    grpc_error = FakeCall()
    grpc_error._code = grpc.StatusCode.UNAVAILABLE
    return grpc_error


def test_watch_jwt_bundles_updates_keeps_retrying_with_capped_backoff_after_many_attempts(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=_retryable_grpc_error()
    )
    retry_handler = RetryHandler(RetryPolicy(max_backoff=5))
    # Past the point where the exact integer power no longer converts to a float.
    retry_handler.attempt = 1100
    cancel_handler = _CancelOnWaitHandler()
    errors: list[Exception] = []

    thread, escaped = _run_watcher_in_thread(
        lambda: client._watch_jwt_bundles_updates(
            cancel_handler,
            retry_handler,
            lambda _: pytest.fail('unexpected update'),
            errors.append,
        )
    )
    thread.join(timeout=5)

    assert escaped == []
    assert not thread.is_alive()
    assert errors == []
    assert cancel_handler.backoffs == [5]


def test_watch_jwt_bundles_updates_reports_failure_while_scheduling_grpc_retry(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=_retryable_grpc_error()
    )
    errors: list[Exception] = []

    thread, escaped = _run_watcher_in_thread(
        lambda: client._watch_jwt_bundles_updates(
            StreamCancelHandler(),
            _RaisingBackoffRetryHandler(),
            lambda _: pytest.fail('unexpected update'),
            errors.append,
        )
    )
    thread.join(timeout=5)

    assert escaped == []
    assert not thread.is_alive()
    assert len(errors) == 1
    assert isinstance(errors[0], WorkloadApiError)
    assert str(errors[0]) == 'backoff failed'


def test_watch_jwt_bundles_updates_reports_failure_while_scheduling_reconnect_after_eof(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(return_value=_FakeStream())
    errors: list[Exception] = []

    thread, escaped = _run_watcher_in_thread(
        lambda: client._watch_jwt_bundles_updates(
            StreamCancelHandler(),
            _RaisingBackoffRetryHandler(),
            lambda _: pytest.fail('unexpected update'),
            errors.append,
        )
    )
    thread.join(timeout=5)

    assert escaped == []
    assert not thread.is_alive()
    assert len(errors) == 1
    assert str(errors[0]) == 'backoff failed'
