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

from collections.abc import Callable, Iterator

import base64
import json
import queue
import tempfile
import threading
import time
import warnings
from concurrent import futures
from typing import cast
from unittest.mock import Mock, patch

import grpc
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from pytest_mock import MockerFixture

from spiffe import JwtBundle, JwtBundleSet
from spiffe._proto import workload_pb2, workload_pb2_grpc
from spiffe.workloadapi.jwt_source import JwtSource
from spiffe.workloadapi.workload_api_client import WorkloadApiClient
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.bundle.jwt_bundle.errors import AuthorityNotFoundError
from spiffe.svid.jwt_svid import JwtSvid
from spiffe.workloadapi.errors import JwtSourceError, FetchJwtSvidError, WorkloadApiError
from spiffe.errors import ArgumentError
from testutils.jwt import (
    generate_test_jwt_token,
    JWKS_1_EC_KEY,
    JWKS_2_EC_1_RSA_KEYS,
    TEST_AUDIENCE,
    extract_key_pair_pems,
)
from testutils.utils import FakeCall, unary_rpc

SPIFFE_ID = SpiffeId('spiffe://domain.test/my_service')


class _FakeCancelHandler:
    def __init__(self) -> None:
        self.cancelled = threading.Event()
        self.cancel_count = 0

    def cancel(self) -> None:
        self.cancel_count += 1
        self.cancelled.set()


class _FakeJwtClient:
    def __init__(
        self,
        cancel_handler: _FakeCancelHandler,
        *,
        stream_delay: float = 0,
        stream_error: Exception | None = None,
        jwt_bundle_set: JwtBundleSet | None = None,
    ) -> None:
        self.cancel_handler = cancel_handler
        self.stream_delay = stream_delay
        self.stream_error = stream_error
        self.jwt_bundle_set = jwt_bundle_set
        self.close_count = 0

    def stream_jwt_bundles(
        self,
        on_success: Callable[[JwtBundleSet], None],
        on_error: Callable[[Exception], None],
    ) -> _FakeCancelHandler:
        if self.stream_delay:
            time.sleep(self.stream_delay)
        if self.stream_error:
            on_error(self.stream_error)
        if self.jwt_bundle_set:
            on_success(self.jwt_bundle_set)
        return self.cancel_handler

    def close(self) -> None:
        self.close_count += 1


@pytest.fixture
def client() -> WorkloadApiClient:
    with patch.object(WorkloadApiClient, '_check_spiffe_socket_exists') as mock_check:
        mock_check.return_value = None
        client_instance = WorkloadApiClient('unix:///dummy.path')
    return client_instance


def mock_client_get_jwt_svid(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    jwt_svid = generate_test_jwt_token(spiffe_id=str(SPIFFE_ID))

    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(
        workload_pb2.JWTSVIDResponse(
            svids=[
                workload_pb2.JWTSVID(
                    spiffe_id=str(SPIFFE_ID),
                    svid=jwt_svid,
                )
            ]
        )
    )


def mock_client_fetch_jwt_bundles(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    jwt_bundles = {'domain.test': JWKS_1_EC_KEY, 'domain.prod': JWKS_2_EC_1_RSA_KEYS}

    def response_generator() -> Iterator[workload_pb2.JWTBundlesResponse]:
        yield workload_pb2.JWTBundlesResponse(bundles=jwt_bundles)
        yield workload_pb2.JWTBundlesResponse(bundles=jwt_bundles)

    # Use side_effect to return a new generator each time FetchJWTBundles is called.
    # This ensures the generator is fresh and not exhausted, without extra state management.
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=lambda *args, **kwargs: response_generator()
    )


def make_jwt_bundle_set() -> JwtBundleSet:
    bundle = JwtBundle.parse(TrustDomain('domain.test'), JWKS_1_EC_KEY)
    return JwtBundleSet.of([bundle])


def test_jwt_source_init_timeout_cancels_stream_and_closes_owned_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeJwtClient(cancel_handler, stream_delay=0.05)

    with patch('spiffe.workloadapi.jwt_source.WorkloadApiClient', return_value=fake_client):
        with pytest.raises(JwtSourceError):
            JwtSource(timeout_in_seconds=0.001)

    assert fake_client.close_count == 1
    assert cancel_handler.cancelled.wait(timeout=1)


def test_jwt_source_init_failure_closes_owned_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeJwtClient(cancel_handler, stream_error=Exception("boom"))

    with patch('spiffe.workloadapi.jwt_source.WorkloadApiClient', return_value=fake_client):
        with pytest.raises(JwtSourceError):
            JwtSource(timeout_in_seconds=1)

    assert fake_client.close_count == 1
    assert cancel_handler.cancelled.wait(timeout=1)


def test_jwt_source_init_timeout_does_not_close_external_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeJwtClient(cancel_handler, stream_delay=0.05)

    with pytest.raises(JwtSourceError):
        JwtSource(cast(WorkloadApiClient, fake_client), timeout_in_seconds=0.001)

    assert fake_client.close_count == 0
    assert cancel_handler.cancelled.wait(timeout=1)


def test_jwt_source_on_error_after_init_closes_owned_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeJwtClient(cancel_handler, jwt_bundle_set=make_jwt_bundle_set())

    with patch('spiffe.workloadapi.jwt_source.WorkloadApiClient', return_value=fake_client):
        jwt_source = JwtSource(timeout_in_seconds=1)

    jwt_source._on_error(WorkloadApiError("Test error"))

    assert fake_client.close_count == 1
    assert cancel_handler.cancelled.wait(timeout=1)


def test_jwt_source_subscription_and_unsubscription_behavior(mocker: MockerFixture) -> None:
    # Prepare mock callback
    mock_callback = mocker.MagicMock()

    # Prepare the JwtSource, with a client that sends nothing after the first update
    client = _FakeJwtClient(_FakeCancelHandler(), jwt_bundle_set=make_jwt_bundle_set())
    with JwtSource(cast(WorkloadApiClient, client)) as jwt_source:
        # Subscribe the mock callback to JwtSource updates
        jwt_source.subscribe_for_updates(mock_callback)

        # Prepare mock JwtBundle data
        bundle = JwtBundle.parse(TrustDomain('domain.test'), JWKS_1_EC_KEY)
        bundle_set = JwtBundleSet.of([bundle])

        # Trigger notification updating the source
        jwt_source._set_jwt_bundle_set(bundle_set)

        # Verify that the mock callback was called
        mock_callback.assert_called_once_with()

        # Unsubscribe the mock callback
        jwt_source.unsubscribe_for_updates(mock_callback)

        # Reset mock to clear the call history
        mock_callback.reset_mock()

        # Trigger notification again
        jwt_source._set_jwt_bundle_set(bundle_set)

        # Verify that the mock callback wasn't called this time
        mock_callback.assert_not_called()


def test_get_jwt_svid(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    with JwtSource(client) as jwt_source:
        jwt_svid = jwt_source.fetch_svid(TEST_AUDIENCE, subject=SPIFFE_ID)

    assert jwt_svid._spiffe_id == SPIFFE_ID
    assert jwt_svid._audience == TEST_AUDIENCE


def test_get_jwt_svid_no_subject(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    with JwtSource(client) as jwt_source:
        jwt_svid = jwt_source.fetch_svid(TEST_AUDIENCE)

    assert jwt_svid._spiffe_id == SPIFFE_ID
    assert jwt_svid._audience == TEST_AUDIENCE


def test_fetch_svid_passes_timeout_to_client(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)
    fetch_spy = mocker.spy(client, 'fetch_jwt_svid')

    with JwtSource(client) as jwt_source:
        jwt_source.fetch_svid(TEST_AUDIENCE, subject=SPIFFE_ID, timeout=4.0)

    assert fetch_spy.call_args.kwargs['timeout'] == 4.0
    fetch_jwt_svid_stub = cast(Mock, client._spiffe_workload_api_stub.FetchJWTSVID)
    assert fetch_jwt_svid_stub.future.call_args.kwargs['timeout'] == 4.0


def test_fetch_svids_passes_timeout_to_client(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)
    fetch_spy = mocker.spy(client, 'fetch_jwt_svids')

    with JwtSource(client) as jwt_source:
        jwt_source.fetch_svids(TEST_AUDIENCE, subject=SPIFFE_ID, timeout=4.0)

    assert fetch_spy.call_args.kwargs['timeout'] == 4.0
    fetch_jwt_svid_stub = cast(Mock, client._spiffe_workload_api_stub.FetchJWTSVID)
    assert fetch_jwt_svid_stub.future.call_args.kwargs['timeout'] == 4.0


def test_fetch_svid_defaults_timeout_to_none(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    with JwtSource(client) as jwt_source:
        jwt_source.fetch_svid(TEST_AUDIENCE, subject=SPIFFE_ID)

    fetch_jwt_svid_stub = cast(Mock, client._spiffe_workload_api_stub.FetchJWTSVID)
    assert fetch_jwt_svid_stub.future.call_args.kwargs['timeout'] is None


def test_get_jwt_svid_exception(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    with JwtSource(client) as jwt_source:
        with pytest.raises(ArgumentError) as err:
            _ = jwt_source.fetch_svid(set())

    assert str(err.value) == 'Audience cannot be empty'


def test_error_new(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(error=Exception('Mocked Error'))
    mock_client_fetch_jwt_bundles(mocker, client)
    with JwtSource(client) as jwt_source:
        with pytest.raises(FetchJwtSvidError) as err:
            _ = jwt_source.fetch_svid(TEST_AUDIENCE)

    assert str(err.value) == 'Error fetching JWT SVID: Mocked Error'


def test_close(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)
    jwt_source.close()

    assert jwt_source.is_closed()


def test_close_twice(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)
    jwt_source.close()
    jwt_source.close()

    assert jwt_source.is_closed()


def test_is_closed(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)
    assert not jwt_source.is_closed()
    jwt_source.close()
    assert jwt_source.is_closed()


def get_jwt_bundle(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)

    jwt_bundle = jwt_source.get_bundle_for_trust_domain(TrustDomain('domain.test'))
    assert jwt_bundle
    assert len(jwt_bundle.jwt_authorities) == 1


def test_get_jwt_bundle_exception(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    # Mock to raise exception when FetchJWTBundles is called
    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=Exception('Mocked Error'),
    )

    with pytest.raises(JwtSourceError) as err:
        JwtSource(client)

    assert str(err.value) == 'JWT Source error: Failed to create JwtSource: Mocked Error'


def test_jwt_source_closes_on_error_after_init(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    """Test that source closes on error after first update."""
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)

    # Simulate an error after initialization
    jwt_source._on_error(WorkloadApiError("Test error"))

    # Source should be closed and accessing bundles should raise error
    with pytest.raises(JwtSourceError) as err:
        _ = jwt_source.bundles
    assert 'source has error' in str(err.value)

    with pytest.raises(JwtSourceError) as err:
        _ = jwt_source.get_bundle_for_trust_domain(TrustDomain('domain.test'))
    assert 'source has error' in str(err.value)


def test_jwt_source_bundles_returns_frozenset(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    """Test that bundles property returns frozenset."""
    mock_client_fetch_jwt_bundles(mocker, client)

    with JwtSource(client) as jwt_source:
        bundles = jwt_source.bundles

    # Should return frozenset
    assert isinstance(bundles, frozenset)


def test_jwt_source_unsubscribe_missing_callback(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    """Test that unsubscribe handles missing callback gracefully."""
    mock_client_fetch_jwt_bundles(mocker, client)

    with JwtSource(client) as jwt_source:
        # Unsubscribe a callback that was never subscribed - should not raise
        callback = mocker.MagicMock()
        jwt_source.unsubscribe_for_updates(callback)  # Should not raise ValueError


# Fetching from a closed JwtSource: a source that owns its client raises, because the client is
# closed with the source. A source with a caller-supplied client still fetches through it, but
# warns that this will raise in the next breaking release.

_FETCH_METHODS = ['fetch_svid', 'fetch_svids']
_CLOSED_FETCH_WARNING = 'closed JwtSource'


def _fetch(jwt_source: JwtSource, method: str, audience: set[str]) -> object:
    if method == 'fetch_svid':
        return jwt_source.fetch_svid(audience)
    return jwt_source.fetch_svids(audience)


def _fetch_jwt_svid_calls(client: WorkloadApiClient) -> int:
    fetch_jwt_svid_stub = cast(Mock, client._spiffe_workload_api_stub.FetchJWTSVID)
    return cast(int, fetch_jwt_svid_stub.future.call_count)


def _assert_fetched(result: object, method: str) -> None:
    svids = [result] if method == 'fetch_svid' else cast(list[object], result)
    assert len(svids) == 1
    svid = svids[0]
    assert isinstance(svid, JwtSvid)
    assert svid.spiffe_id == SPIFFE_ID


def _mock_jwt_bundles_then_terminal_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> threading.Event:
    """The bundle stream sends one update, then ends with INVALID_ARGUMENT once the returned
    event is set, so the source closes itself after construction."""
    grpc_error = FakeCall()
    grpc_error._code = grpc.StatusCode.INVALID_ARGUMENT
    jwt_bundles = {'domain.test': JWKS_1_EC_KEY}
    fail = threading.Event()

    def response_generator() -> Iterator[workload_pb2.JWTBundlesResponse]:
        yield workload_pb2.JWTBundlesResponse(bundles=jwt_bundles)
        fail.wait(5)
        raise grpc_error

    client._spiffe_workload_api_stub.FetchJWTBundles = mocker.Mock(
        side_effect=lambda *args, **kwargs: response_generator()
    )
    return fail


def _end_stream_and_wait_until_closed(jwt_source: JwtSource, fail: threading.Event) -> None:
    fail.set()
    deadline = time.monotonic() + 5
    while not jwt_source.is_closed():
        assert time.monotonic() < deadline, 'JwtSource did not close after the terminal error'
        time.sleep(0.01)


def _signal_when_client_closed(
    mocker: MockerFixture, client: WorkloadApiClient
) -> threading.Event:
    """Returns an event set once client.close() has returned. JwtSource marks itself closed
    before it closes an owned client, so is_closed() alone doesn't mean the client is closed."""
    closed = threading.Event()
    close = client.close

    def close_then_signal() -> None:
        close()
        closed.set()

    mocker.patch.object(client, 'close', side_effect=close_then_signal)
    return closed


@pytest.mark.parametrize('method', _FETCH_METHODS)
def test_fetch_from_closed_source_with_supplied_client_warns_and_fetches(
    mocker: MockerFixture, client: WorkloadApiClient, method: str
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)
    jwt_source = JwtSource(client)
    jwt_source.close()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        result = _fetch(jwt_source, method, TEST_AUDIENCE)

    assert [w.category for w in caught] == [FutureWarning]
    assert _CLOSED_FETCH_WARNING in str(caught[0].message)
    assert f'JwtSource.{method}' in str(caught[0].message)
    assert caught[0].filename == __file__
    _assert_fetched(result, method)
    assert _fetch_jwt_svid_calls(client) == 1


@pytest.mark.parametrize('method', _FETCH_METHODS)
def test_fetch_after_terminal_error_with_supplied_client_warns_and_fetches(
    mocker: MockerFixture, client: WorkloadApiClient, method: str
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    fail = _mock_jwt_bundles_then_terminal_error(mocker, client)
    jwt_source = JwtSource(client)
    _end_stream_and_wait_until_closed(jwt_source, fail)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        result = _fetch(jwt_source, method, TEST_AUDIENCE)

    assert [w.category for w in caught] == [FutureWarning]
    assert _CLOSED_FETCH_WARNING in str(caught[0].message)
    assert 'StatusCode.INVALID_ARGUMENT' in str(caught[0].message)
    assert caught[0].filename == __file__
    _assert_fetched(result, method)
    assert _fetch_jwt_svid_calls(client) == 1


@pytest.mark.parametrize('method', _FETCH_METHODS)
def test_fetch_from_closed_source_with_supplied_client_warns_on_every_call(
    mocker: MockerFixture, client: WorkloadApiClient, method: str
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)
    jwt_source = JwtSource(client)
    jwt_source.close()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        _fetch(jwt_source, method, TEST_AUDIENCE)
        _fetch(jwt_source, method, TEST_AUDIENCE)

    assert [w.category for w in caught] == [FutureWarning, FutureWarning]
    assert _fetch_jwt_svid_calls(client) == 2


@pytest.mark.parametrize('method', _FETCH_METHODS)
def test_supplied_client_stays_usable_after_fetch_from_closed_source(
    mocker: MockerFixture, client: WorkloadApiClient, method: str
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)
    jwt_source = JwtSource(client)
    jwt_source.close()
    with pytest.warns(FutureWarning, match=_CLOSED_FETCH_WARNING):
        _fetch(jwt_source, method, TEST_AUDIENCE)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        jwt_svid = client.fetch_jwt_svid(TEST_AUDIENCE)

    assert caught == []
    assert jwt_svid.spiffe_id == SPIFFE_ID
    assert _fetch_jwt_svid_calls(client) == 2


@pytest.mark.parametrize('method', _FETCH_METHODS)
@pytest.mark.parametrize('terminal_error', [False, True])
def test_fetch_from_closed_source_with_owned_client_raises_without_warning(
    mocker: MockerFixture, client: WorkloadApiClient, method: str, terminal_error: bool
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    fail = threading.Event()
    if terminal_error:
        fail = _mock_jwt_bundles_then_terminal_error(mocker, client)
    else:
        mock_client_fetch_jwt_bundles(mocker, client)
    with patch('spiffe.workloadapi.jwt_source.WorkloadApiClient', return_value=client):
        jwt_source = JwtSource()
    if terminal_error:
        client_closed = _signal_when_client_closed(mocker, client)
        _end_stream_and_wait_until_closed(jwt_source, fail)
        assert client_closed.wait(5), (
            'JwtSource did not close its client after the terminal error'
        )
    else:
        jwt_source.close()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        with pytest.raises(FetchJwtSvidError):
            _fetch(jwt_source, method, TEST_AUDIENCE)

    assert caught == []
    assert _fetch_jwt_svid_calls(client) == 0


@pytest.mark.parametrize('method', _FETCH_METHODS)
@pytest.mark.parametrize('owns_client', [False, True])
def test_fetch_from_open_source_does_not_warn(
    mocker: MockerFixture, client: WorkloadApiClient, method: str, owns_client: bool
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)
    if owns_client:
        with patch('spiffe.workloadapi.jwt_source.WorkloadApiClient', return_value=client):
            jwt_source = JwtSource()
    else:
        jwt_source = JwtSource(client)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        result = _fetch(jwt_source, method, TEST_AUDIENCE)

    assert caught == []
    _assert_fetched(result, method)
    jwt_source.close()


@pytest.mark.parametrize('method', _FETCH_METHODS)
@pytest.mark.parametrize('terminal_error', [False, True])
def test_fetch_from_closed_source_with_empty_audience_raises_argument_error_first(
    mocker: MockerFixture, client: WorkloadApiClient, method: str, terminal_error: bool
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    fail = threading.Event()
    if terminal_error:
        fail = _mock_jwt_bundles_then_terminal_error(mocker, client)
    else:
        mock_client_fetch_jwt_bundles(mocker, client)
    jwt_source = JwtSource(client)
    if terminal_error:
        _end_stream_and_wait_until_closed(jwt_source, fail)
    else:
        jwt_source.close()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        with pytest.raises(ArgumentError, match='Audience cannot be empty'):
            _fetch(jwt_source, method, set())

    assert caught == []
    assert _fetch_jwt_svid_calls(client) == 0


class _BundleServer(workload_pb2_grpc.SpiffeWorkloadAPIServicer):
    """A Workload API that sends the responses in the queue, until it gets None."""

    def __init__(self) -> None:
        self.responses: queue.Queue[workload_pb2.JWTBundlesResponse | None] = queue.Queue()

    def send(self, **jwks: list[dict[str, str]]) -> None:
        """Sends the JWK Sets of the trust domains <name>.test."""
        bundles = {
            f'spiffe://{name}.test': json.dumps({'keys': keys}).encode()
            for name, keys in jwks.items()
        }
        self.responses.put(workload_pb2.JWTBundlesResponse(bundles=bundles))

    def FetchJWTBundles(
        self, request: workload_pb2.JWTBundlesRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.JWTBundlesResponse]:
        yield from iter(self.responses.get, None)


def _p256_jwk(x: int, y: int, kid: str) -> dict[str, str]:
    coordinates = {
        name: base64.urlsafe_b64encode(value.to_bytes(32, 'big')).rstrip(b'=').decode()
        for name, value in (('x', x), ('y', y))
    }
    return {'kty': 'EC', 'crv': 'P-256', 'use': 'jwt-svid', 'kid': kid, **coordinates}


def test_authority_removal_takes_effect_with_an_unusable_key_in_another_bundle() -> None:
    # Every update replaces all authorities, so a bundle that isn't updated has the wrong ones.
    keys = {
        kid: ec.generate_private_key(ec.SECP256R1())
        for kid in ('own 1', 'own 2', 'federated 1', 'federated 2', 'federated 3')
    }
    numbers = {kid: key.public_key().public_numbers() for kid, key in keys.items()}
    jwks = {kid: _p256_jwk(number.x, number.y, kid) for kid, number in numbers.items()}
    # A point that isn't on the curve.
    unusable = _p256_jwk(1, 1, 'unusable')
    own, federated = TrustDomain('own.test'), TrustDomain('federated.test')

    def assert_authorities(source: JwtSource, trust_domain: TrustDomain, *kids: str) -> None:
        bundle = source.get_bundle_for_trust_domain(trust_domain)
        assert bundle is not None
        authorities = {
            kid: cast(ec.EllipticCurvePublicKey, key).public_numbers()
            for kid, key in bundle.jwt_authorities.items()
        }
        assert authorities == {kid: numbers[kid] for kid in kids}

    def validate(source: JwtSource, kid: str) -> SpiffeId:
        token = generate_test_jwt_token(
            private_key_pem=extract_key_pair_pems(keys[kid])[0],
            kid=kid,
            alg='ES256',
            spiffe_id='spiffe://own.test/workload',
        )
        bundle = source.get_bundle_for_trust_domain(own)
        assert bundle is not None
        return JwtSvid.parse_and_validate(token, bundle, TEST_AUDIENCE).spiffe_id

    api = _BundleServer()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    workload_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(  # type: ignore[no-untyped-call]
        api, server
    )
    # A short directory: Unix socket paths are limited to about 100 bytes.
    with tempfile.TemporaryDirectory(prefix='spiffe') as directory:
        server.add_insecure_port(f'unix:{directory}/agent.sock')
        server.start()
        try:
            api.send(own=[jwks['own 1']], federated=[jwks['federated 1']])
            with JwtSource(
                socket_path=f'unix:{directory}/agent.sock', timeout_in_seconds=10
            ) as source:
                assert_authorities(source, own, 'own 1')
                assert_authorities(source, federated, 'federated 1')
                assert validate(source, 'own 1') == SpiffeId('spiffe://own.test/workload')

                updated = threading.Event()
                source.subscribe_for_updates(updated.set)
                api.send(own=[jwks['own 2']], federated=[unusable, jwks['federated 2']])
                assert updated.wait(10)

                assert_authorities(source, own, 'own 2')
                assert_authorities(source, federated, 'federated 2')
                assert validate(source, 'own 2') == SpiffeId('spiffe://own.test/workload')
                with pytest.raises(AuthorityNotFoundError):
                    validate(source, 'own 1')

                # Only an unusable key: the bundle is there, without authorities.
                updated.clear()
                api.send(own=[unusable], federated=[jwks['federated 3']])
                assert updated.wait(10)

                assert_authorities(source, own)
                assert_authorities(source, federated, 'federated 3')
                with pytest.raises(AuthorityNotFoundError):
                    validate(source, 'own 2')
                assert not source.is_closed()
        finally:
            api.responses.put(None)
            server.stop(grace=None)
