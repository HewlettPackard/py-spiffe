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

import threading
import time
from typing import cast
from unittest.mock import Mock, patch

import pytest
from pytest_mock import MockerFixture

from spiffe import JwtBundle, JwtBundleSet
from spiffe._proto import workload_pb2
from spiffe.workloadapi.jwt_source import JwtSource
from spiffe.workloadapi.workload_api_client import WorkloadApiClient
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.workloadapi.errors import JwtSourceError, FetchJwtSvidError, WorkloadApiError
from spiffe.errors import ArgumentError
from testutils.jwt import (
    generate_test_jwt_token,
    JWKS_1_EC_KEY,
    JWKS_2_EC_1_RSA_KEYS,
    TEST_AUDIENCE,
)
from testutils.utils import unary_rpc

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


def test_jwt_source_subscription_and_unsubscription_behavior(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    # Prepare mock callback
    mock_callback = mocker.MagicMock()

    # Prepare the JwtSource
    mock_client_fetch_jwt_bundles(mocker, client)
    jwt_source = JwtSource(client)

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

    jwt_source = JwtSource(client)
    jwt_svid = jwt_source.fetch_svid(TEST_AUDIENCE, subject=SPIFFE_ID)

    assert jwt_svid._spiffe_id == SPIFFE_ID
    assert jwt_svid._audience == TEST_AUDIENCE


def test_get_jwt_svid_no_subject(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)
    jwt_svid = jwt_source.fetch_svid(TEST_AUDIENCE)

    assert jwt_svid._spiffe_id == SPIFFE_ID
    assert jwt_svid._audience == TEST_AUDIENCE


def test_fetch_svid_passes_timeout_to_client(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)
    fetch_spy = mocker.spy(client, 'fetch_jwt_svid')

    jwt_source = JwtSource(client)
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

    jwt_source = JwtSource(client)
    jwt_source.fetch_svids(TEST_AUDIENCE, subject=SPIFFE_ID, timeout=4.0)

    assert fetch_spy.call_args.kwargs['timeout'] == 4.0
    fetch_jwt_svid_stub = cast(Mock, client._spiffe_workload_api_stub.FetchJWTSVID)
    assert fetch_jwt_svid_stub.future.call_args.kwargs['timeout'] == 4.0


def test_fetch_svid_defaults_timeout_to_none(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)
    jwt_source.fetch_svid(TEST_AUDIENCE, subject=SPIFFE_ID)

    fetch_jwt_svid_stub = cast(Mock, client._spiffe_workload_api_stub.FetchJWTSVID)
    assert fetch_jwt_svid_stub.future.call_args.kwargs['timeout'] is None


def test_get_jwt_svid_exception(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    mock_client_get_jwt_svid(mocker, client)
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)
    with pytest.raises(ArgumentError) as err:
        _ = jwt_source.fetch_svid(set())

    assert str(err.value) == 'Audience cannot be empty'


def test_error_new(mocker: MockerFixture, client: WorkloadApiClient) -> None:
    client._spiffe_workload_api_stub.FetchJWTSVID = unary_rpc(error=Exception('Mocked Error'))
    mock_client_fetch_jwt_bundles(mocker, client)
    jwt_source = JwtSource(client)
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

    jwt_source = JwtSource(client)
    bundles = jwt_source.bundles

    # Should return frozenset
    assert isinstance(bundles, frozenset)


def test_jwt_source_unsubscribe_missing_callback(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    """Test that unsubscribe handles missing callback gracefully."""
    mock_client_fetch_jwt_bundles(mocker, client)

    jwt_source = JwtSource(client)

    # Unsubscribe a callback that was never subscribed - should not raise
    callback = mocker.MagicMock()
    jwt_source.unsubscribe_for_updates(callback)  # Should not raise ValueError
