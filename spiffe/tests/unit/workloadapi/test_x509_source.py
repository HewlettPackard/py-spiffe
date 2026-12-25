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

from collections.abc import Callable
import threading
import time
from typing import cast
from unittest.mock import patch

import pytest
from pytest_mock import MockerFixture

from spiffe import X509Svid, X509Bundle, X509BundleSet
from spiffe._proto import workload_pb2
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.workloadapi.errors import X509SourceError, WorkloadApiError
from spiffe.workloadapi.x509_context import X509Context
from spiffe.workloadapi.x509_source import X509Source

from spiffe.workloadapi.workload_api_client import (
    WorkloadApiClient,
)
from testutils.certs import FEDERATED_BUNDLE, CHAIN1, KEY1, BUNDLE, CHAIN2, KEY2


class _FakeCancelHandler:
    def __init__(self) -> None:
        self.cancelled = threading.Event()
        self.cancel_count = 0

    def cancel(self) -> None:
        self.cancel_count += 1
        self.cancelled.set()


class _FakeX509Client:
    def __init__(
        self,
        cancel_handler: _FakeCancelHandler,
        *,
        stream_delay: float = 0,
        stream_error: Exception | None = None,
        x509_context: X509Context | None = None,
    ) -> None:
        self.cancel_handler = cancel_handler
        self.stream_delay = stream_delay
        self.stream_error = stream_error
        self.x509_context = x509_context
        self.close_count = 0
        self.on_success: Callable[[X509Context], None] | None = None

    def stream_x509_contexts(
        self,
        on_success: Callable[[X509Context], None],
        on_error: Callable[[Exception], None],
    ) -> _FakeCancelHandler:
        self.on_success = on_success
        if self.stream_delay:
            time.sleep(self.stream_delay)
        if self.stream_error:
            on_error(self.stream_error)
        if self.x509_context:
            on_success(self.x509_context)
        return self.cancel_handler

    def close(self) -> None:
        self.close_count += 1


@pytest.fixture
def client() -> WorkloadApiClient:
    with patch.object(WorkloadApiClient, '_check_spiffe_socket_exists') as mock_check:
        mock_check.return_value = None
        client_instance = WorkloadApiClient('unix:///dummy.path')
    return client_instance


def mock_client_return_multiple_svids(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    federated_bundles = {'domain.test': FEDERATED_BUNDLE}

    client._spiffe_workload_api_stub.FetchX509SVID = mocker.Mock(
        return_value=iter(
            [
                workload_pb2.X509SVIDResponse(
                    svids=[
                        workload_pb2.X509SVID(
                            spiffe_id='spiffe://example.org/service',
                            x509_svid=CHAIN1,
                            x509_svid_key=KEY1,
                            bundle=BUNDLE,
                        ),
                        workload_pb2.X509SVID(
                            spiffe_id='spiffe://example.org/service2',
                            x509_svid=CHAIN2,
                            x509_svid_key=KEY2,
                            bundle=BUNDLE,
                        ),
                    ],
                    federated_bundles=federated_bundles,
                )
            ]
        )
    )


def make_x509_context() -> X509Context:
    svid = X509Svid.parse_raw(CHAIN1, KEY1)
    bundle = X509Bundle.parse_raw(TrustDomain("example.org"), BUNDLE)
    bundle_set = X509BundleSet.of([bundle])
    return X509Context([svid], bundle_set)


def test_x509_source_get_default_x509_svid(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    with X509Source(client) as x509_source:
        with pytest.warns(DeprecationWarning, match='X509Source.svid is deprecated'):
            x509_svid = x509_source.svid
    assert x509_svid.spiffe_id == SpiffeId('spiffe://example.org/service')


def test_x509_source_get_x509_svid_with_picker(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    with X509Source(client, svid_picker=lambda svids: svids[1]) as x509_source:
        with pytest.warns(DeprecationWarning, match='X509Source.svid is deprecated'):
            x509_svid = x509_source.svid
    assert x509_svid.spiffe_id == SpiffeId('spiffe://example.org/service2')


def test_x509_source_picker_selects_svid_by_hint(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    client._spiffe_workload_api_stub.FetchX509SVID = mocker.Mock(
        return_value=iter(
            [
                workload_pb2.X509SVIDResponse(
                    svids=[
                        workload_pb2.X509SVID(
                            spiffe_id='spiffe://example.org/service',
                            x509_svid=CHAIN1,
                            x509_svid_key=KEY1,
                            bundle=BUNDLE,
                            hint='internal',
                        ),
                        workload_pb2.X509SVID(
                            spiffe_id='spiffe://example.org/service2',
                            x509_svid=CHAIN2,
                            x509_svid_key=KEY2,
                            bundle=BUNDLE,
                            hint='external',
                        ),
                    ],
                )
            ]
        )
    )
    received_hints: list[str] = []

    def pick_external(svids: list[X509Svid]) -> X509Svid:
        received_hints.extend(svid.hint for svid in svids)
        for svid in svids:
            if svid.hint == 'external':
                return svid
        raise ValueError("no SVID with hint 'external'")

    with X509Source(client, svid_picker=pick_external) as x509_source:
        default_svid = x509_source.get_x509_context().default_svid

    assert received_hints == ['internal', 'external']
    assert default_svid.spiffe_id == SpiffeId('spiffe://example.org/service2')
    assert default_svid.hint == 'external'


def _hint_picker(hint: str) -> Callable[[list[X509Svid]], X509Svid]:
    def pick(svids: list[X509Svid]) -> X509Svid:
        for svid in svids:
            if svid.hint == hint:
                return svid
        raise ValueError(f"no SVID with hint '{hint}'")

    return pick


def test_x509_source_picker_fails_closed_when_hint_missing(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    with pytest.raises(X509SourceError) as err:
        X509Source(client, svid_picker=_hint_picker('external'))

    assert str(err.value) == (
        "X.509 Source error: Failed to create X509Source: "
        "Failed to pick X509 SVID: no SVID with hint 'external'"
    )


def test_x509_source_picker_failure_on_later_update_closes_source_permanently() -> None:
    cancel_handler = _FakeCancelHandler()
    bundle_set = make_x509_context().x509_bundle_set
    hinted_context = X509Context(
        [X509Svid.parse_raw(CHAIN1, KEY1, hint='internal')], bundle_set
    )
    fake_client = _FakeX509Client(cancel_handler, x509_context=hinted_context)

    x509_source = X509Source(
        cast(WorkloadApiClient, fake_client), svid_picker=_hint_picker('internal')
    )
    assert not x509_source.is_closed()
    assert fake_client.on_success is not None

    fake_client.on_success(X509Context([X509Svid.parse_raw(CHAIN2, KEY2)], bundle_set))

    assert x509_source.is_closed()
    assert cancel_handler.cancelled.wait(timeout=1)
    with pytest.raises(X509SourceError) as err:
        x509_source.get_x509_context()
    assert str(err.value) == (
        "X.509 Source error: Cannot get X.509 context: source has error: "
        "Failed to pick X509 SVID: no SVID with hint 'internal'"
    )

    fake_client.on_success(hinted_context)

    assert x509_source.is_closed()
    with pytest.raises(X509SourceError):
        x509_source.get_x509_context()


def test_x509_source_get_x509_context(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    with X509Source(client) as x509_source:
        x509_context = x509_source.get_x509_context()

    assert x509_context.default_svid.spiffe_id == SpiffeId('spiffe://example.org/service')
    assert {bundle.trust_domain for bundle in x509_context.x509_bundle_set.bundles} == {
        TrustDomain('example.org'),
        TrustDomain('domain.test'),
    }


def test_x509_source_get_x509_svid_with_invalid_picker(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    with pytest.raises(X509SourceError) as err:
        # the picker selects an element from the list that doesn't exist
        X509Source(client, svid_picker=lambda svids: svids[2])

    assert (
        str(err.value)
        == 'X.509 Source error: Failed to create X509Source: Failed to pick X509 SVID: list index out of range'
    )


def test_x509_source_init_timeout_cancels_stream_and_closes_owned_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeX509Client(cancel_handler, stream_delay=0.05)

    with patch('spiffe.workloadapi.x509_source.WorkloadApiClient', return_value=fake_client):
        with pytest.raises(X509SourceError):
            X509Source(timeout_in_seconds=0.001)

    assert fake_client.close_count == 1
    assert cancel_handler.cancelled.wait(timeout=1)


def test_x509_source_init_failure_closes_owned_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeX509Client(cancel_handler, stream_error=Exception("boom"))

    with patch('spiffe.workloadapi.x509_source.WorkloadApiClient', return_value=fake_client):
        with pytest.raises(X509SourceError):
            X509Source(timeout_in_seconds=1)

    assert fake_client.close_count == 1
    assert cancel_handler.cancelled.wait(timeout=1)


def test_x509_source_init_timeout_does_not_close_external_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeX509Client(cancel_handler, stream_delay=0.05)

    with pytest.raises(X509SourceError):
        X509Source(cast(WorkloadApiClient, fake_client), timeout_in_seconds=0.001)

    assert fake_client.close_count == 0
    assert cancel_handler.cancelled.wait(timeout=1)


def test_x509_source_on_error_after_init_closes_owned_client() -> None:
    cancel_handler = _FakeCancelHandler()
    fake_client = _FakeX509Client(cancel_handler, x509_context=make_x509_context())

    with patch('spiffe.workloadapi.x509_source.WorkloadApiClient', return_value=fake_client):
        x509_source = X509Source(timeout_in_seconds=1)

    x509_source._on_error(WorkloadApiError("Test error"))

    assert fake_client.close_count == 1
    assert cancel_handler.cancelled.wait(timeout=1)


def test_x509_source_get_bundle_for_trust_domain(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    with X509Source(client) as x509_source:
        bundle = x509_source.get_bundle_for_trust_domain(TrustDomain('example.org'))
        assert bundle is not None
        assert bundle.trust_domain == TrustDomain('example.org')
        assert len(bundle.x509_authorities) == 1

        bundle = x509_source.get_bundle_for_trust_domain(TrustDomain('domain.test'))
        assert bundle is not None
        assert bundle.trust_domain == TrustDomain('domain.test')
        assert len(bundle.x509_authorities) == 1


def test_x509_source_is_closed_get_svid(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    x509_source = X509Source(client)

    x509_source.close()

    with pytest.raises(X509SourceError) as err:
        with pytest.warns(DeprecationWarning, match='X509Source.svid is deprecated'):
            x509_source.svid

    assert str(err.value) == 'X.509 Source error: Cannot get X.509 SVID: source is closed'


def test_x509_source_is_closed_get_x509_context(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    x509_source = X509Source(client)
    x509_source.close()

    with pytest.raises(X509SourceError) as err:
        x509_source.get_x509_context()

    assert str(err.value) == 'X.509 Source error: Cannot get X.509 context: source is closed'


def test_x509_source_subscription_and_unsubscription_behavior(mocker: MockerFixture) -> None:
    # Prepare mock callback
    mock_callback = mocker.MagicMock()

    # Prepare the X509Source, with a client that sends nothing after the first update
    client = _FakeX509Client(_FakeCancelHandler(), x509_context=make_x509_context())
    with X509Source(cast(WorkloadApiClient, client)) as x509_source:
        # Subscribe the mock callback to X509Source updates
        x509_source.subscribe_for_updates(mock_callback)

        # Prepare mock X509Context data
        svid = X509Svid.parse_raw(CHAIN1, KEY1)
        bundle = X509Bundle.parse_raw(TrustDomain("example.org"), BUNDLE)
        bundle_set = X509BundleSet.of([bundle])
        x509_context = X509Context([svid], bundle_set)

        # Trigger notification updating the source
        x509_source._set_context(x509_context)

        # Verify that the mock callback was called
        mock_callback.assert_called_once_with()

        # Unsubscribe the mock callback
        x509_source.unsubscribe_for_updates(mock_callback)

        # Reset mock to clear the call history
        mock_callback.reset_mock()

        # Trigger notification again
        x509_source._set_context(x509_context)

        # Verify that the mock callback wasn't called this time
        mock_callback.assert_not_called()


def test_x509_source_is_closed_get_bundle(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    x509_source = X509Source(client)

    x509_source.close()

    with pytest.raises(X509SourceError) as err:
        x509_source.get_bundle_for_trust_domain(TrustDomain('example.org'))

    assert str(err.value) == 'X.509 Source error: Cannot get X.509 Bundle: source is closed'


def test_x509_source_closes_on_error_after_init(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    """Test that source closes on error after first update."""
    mock_client_return_multiple_svids(mocker, client)

    x509_source = X509Source(client)

    # Simulate an error after initialization
    x509_source._on_error(WorkloadApiError("Test error"))

    # Source should be closed and accessing svid/bundles should raise error
    with pytest.raises(X509SourceError) as err:
        with pytest.warns(DeprecationWarning, match='X509Source.svid is deprecated'):
            _ = x509_source.svid
    assert 'source has error' in str(err.value)

    with pytest.raises(X509SourceError) as err:
        with pytest.warns(DeprecationWarning, match='X509Source.bundles is deprecated'):
            _ = x509_source.bundles
    assert 'source has error' in str(err.value)


def test_x509_source_get_x509_context_when_source_has_error(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    mock_client_return_multiple_svids(mocker, client)

    x509_source = X509Source(client)
    x509_source._on_error(WorkloadApiError("Test error"))

    with pytest.raises(X509SourceError) as err:
        _ = x509_source.get_x509_context()

    assert 'source has error' in str(err.value)


def test_x509_source_bundles_returns_frozenset(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    """Test that bundles property returns frozenset."""
    mock_client_return_multiple_svids(mocker, client)

    with X509Source(client) as x509_source:
        with pytest.warns(DeprecationWarning, match='X509Source.bundles is deprecated'):
            bundles = x509_source.bundles

    # Should return frozenset
    assert isinstance(bundles, frozenset)


def test_x509_source_unsubscribe_missing_callback(
    mocker: MockerFixture, client: WorkloadApiClient
) -> None:
    """Test that unsubscribe handles missing callback gracefully."""
    mock_client_return_multiple_svids(mocker, client)

    with X509Source(client) as x509_source:
        # Unsubscribe a callback that was never subscribed - should not raise
        callback = mocker.MagicMock()
        x509_source.unsubscribe_for_updates(callback)  # Should not raise ValueError
