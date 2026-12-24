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

# Sends random sequences of agent responses, errors and closures to X509Source and JwtSource, and
# after each one compares what the source shows with a model: the last accepted response, or closed.
#
# The client, its parser and its watch loop are real. Only the gRPC stub and the wait between
# connections are replaced. Each step waits until the watcher asks for the next event or ends, so
# this doesn't cover races.
#
# A failure prints a reduced sequence that can be copied into a test as its body. To keep one that
# applies to both sources, use the `state` fixture instead of its first and last lines.

import base64
import datetime
import json
import queue
import threading
import time
from collections.abc import Iterable, Iterator, Mapping
from typing import Any, Optional, Union
from unittest.mock import patch

import grpc
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    precondition,
    rule,
    run_state_machine_as_test,
)

from spiffe import JwtBundle, JwtSource, X509Bundle, X509Source
from spiffe._proto import workload_pb2
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.workloadapi import workload_api_client
from spiffe.workloadapi.errors import JwtSourceError, X509SourceError
from spiffe.workloadapi.workload_api_client import StreamCancelHandler, WorkloadApiClient

# The same sequences on every run with the same version of Hypothesis. For others, set derandomize
# to False and run pytest with --hypothesis-seed=<number>.
_SETTINGS = settings(
    derandomize=True,
    max_examples=50,
    stateful_step_count=20,
    deadline=None,
    database=None,
)

_TIMEOUT = 5.0

_OWN = 'own.test'
_FEDERATED = ('fed1.test', 'fed2.test', 'fed3.test')
_DOMAINS = (_OWN, *_FEDERATED)

# A sequence names SVIDs by index, and the authorities of a bundle by a set of indexes.
_SVIDS = st.lists(st.integers(0, 2), min_size=1, max_size=3, unique=True)
_AUTHORITIES = st.frozensets(st.integers(0, 1), min_size=1)
_BUNDLES = st.fixed_dictionaries(
    {_OWN: _AUTHORITIES}, optional={domain: _AUTHORITIES for domain in _FEDERATED}
)
_Bundles = Mapping[str, frozenset[int]]


def _certificate(uri: str, key: ec.EllipticCurvePrivateKey, ca: bool) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, uri)])
    now = datetime.datetime.now(datetime.timezone.utc)
    key_usage = x509.KeyUsage(
        digital_signature=not ca,
        key_cert_sign=ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(key_usage, critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False
        )
        .sign(key, hashes.SHA256())
    )


def _der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.DER)


def _jwk(key: ec.EllipticCurvePublicKey, key_id: str) -> dict[str, str]:
    # By hand: the oldest supported PyJWT can't encode an EC key.
    numbers = key.public_numbers()
    x, y = (
        base64.urlsafe_b64encode(number.to_bytes(32, 'big')).rstrip(b'=').decode()
        for number in (numbers.x, numbers.y)
    )
    return {'kty': 'EC', 'crv': 'P-256', 'x': x, 'y': y, 'kid': key_id}


_SVID_KEYS = [ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
_LEAVES = [_certificate(f'spiffe://{_OWN}/workload', key, ca=False) for key in _SVID_KEYS]
_KEYS = {
    domain: [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)] for domain in _DOMAINS
}
_ROOTS = {
    domain: [_certificate(f'spiffe://{domain}', key, ca=True) for key in keys]
    for domain, keys in _KEYS.items()
}


class _RpcError(grpc.RpcError):
    def __init__(self, code: str) -> None:
        self._code = grpc.StatusCode[code]

    def code(self) -> grpc.StatusCode:
        return self._code


_Response = Union[workload_pb2.X509SVIDResponse, workload_pb2.JWTBundlesResponse]


class _Agent:
    """Replaces the gRPC stub, and is the response stream too.

    An event is a response, or what the stream raises.
    """

    def __init__(self) -> None:
        self._events: queue.Queue[Union[_Response, Exception]] = queue.Queue()
        self._waiting = threading.Semaphore(0)
        self._watcher: Optional[threading.Thread] = None
        self.on_its_way: Optional[_Response] = None

    def FetchX509SVID(self, request: object) -> '_Agent':
        self._watcher = threading.current_thread()
        return self

    FetchJWTBundles = FetchX509SVID

    def __iter__(self) -> '_Agent':
        return self

    def __next__(self) -> _Response:
        self._waiting.release()
        event = self._events.get()
        if isinstance(event, Exception):
            raise event
        return event

    def cancel(self) -> bool:
        if self.on_its_way is not None:
            self._events.put(self.on_its_way)
        self._events.put(_RpcError('CANCELLED'))
        return True

    def send(self, event: Union[_Response, Exception]) -> None:
        self._events.put(event)

    def is_watched(self) -> bool:
        return self._watcher is not None and self._watcher.is_alive()

    def settle(self) -> None:
        """Waits until the watcher asks for an event or ends."""
        deadline = time.monotonic() + _TIMEOUT
        while not self._waiting.acquire(timeout=0.001) and self.is_watched():
            assert time.monotonic() < deadline, 'the watcher is stuck'


class _CancelHandler(StreamCancelHandler):
    """Records each wait between connections instead of waiting."""

    def __init__(self) -> None:
        super().__init__()
        self.waits: list[float] = []

    def wait_cancelled(self, timeout: float) -> bool:
        self.waits.append(timeout)
        return self.is_cancelled()


_while_open = precondition(lambda self: not self.closed)
_may_end = precondition(lambda self: not self.closed and self.events >= self.lasts)


class _SourceMachine(RuleBasedStateMachine):
    """One source and the model of it. Each rule sends one event, then compares the two."""

    source: Any  # an X509Source or a JwtSource
    closed_error: type[Exception]

    def __init__(self) -> None:
        super().__init__()
        self.agent = _Agent()
        self.cancel_handler = _CancelHandler()
        with patch.object(WorkloadApiClient, '_check_spiffe_socket_exists'):
            self.client = WorkloadApiClient('unix:///dummy.path')
        self.client._spiffe_workload_api_stub = self.agent  # type: ignore[assignment]

        # The model: the last accepted response, the failures since then, and every wait and
        # notification so far.
        self.svids = [0]
        self.trust_bundles: dict[str, frozenset[int]] = {}
        self.closed = True
        self.failures = 0
        self.waits: list[float] = []
        self.notifications: list[object] = []

        self.received_notifications: list[object] = []

        self.events = 0
        self.lasts = 0

    # What differs between the two sources.

    def _new_source(self) -> object:
        raise NotImplementedError

    def _content(self, domain: str, authorities: frozenset[int]) -> bytes:
        """Returns a bundle as a response carries it."""
        raise NotImplementedError

    def _response(self, contents: Mapping[str, bytes]) -> _Response:
        raise NotImplementedError

    def _expected_authorities(self, authorities: frozenset[int]) -> object:
        raise NotImplementedError

    def _shown_authorities(self, bundle: Any) -> object:
        raise NotImplementedError

    def _shown(self) -> dict[str, object]:
        """Returns what the source shows, or raises if it's closed."""
        raise NotImplementedError

    # Responses.

    def _accepted_response(self) -> _Response:
        """Returns the response that the model describes."""
        return self._response(self._contents())

    def _contents(self) -> dict[str, bytes]:
        return {
            domain: self._content(domain, authorities)
            for domain, authorities in self.trust_bundles.items()
        }

    def _contents_with_change(self, domain: str) -> dict[str, bytes]:
        """Returns the bundles with a valid change in one, for a response to reject.

        A source that applies the valid part then shows it.
        """
        held = self.trust_bundles.get(domain, frozenset())
        changed = frozenset({0, 1}) - held or frozenset({0})
        return {**self._contents(), domain: self._content(domain, changed)}

    # Events.

    # Without lasts, the number of events before the source may close, most sequences would end
    # after two or three.
    @initialize(bundles=_BUNDLES, denials=st.integers(0, 3), lasts=st.integers(0, 10))
    def open(self, bundles: _Bundles, denials: int = 0, lasts: int = 0) -> None:
        self.lasts = lasts
        self.trust_bundles = dict(bundles)
        for _ in range(denials):
            self.agent.send(_RpcError('PERMISSION_DENIED'))
            self._expect_wait()
        self.agent.send(self._accepted_response())
        with patch.object(
            workload_api_client, 'StreamCancelHandler', return_value=self.cancel_handler
        ):
            self.source = self._new_source()
        for _ in range(denials + 2):  # one for each event, and one for the next
            self.agent.settle()
        self.closed = False
        self.failures = 0
        self.source.subscribe_for_updates(self._on_update)
        self._check()

    @_while_open
    @rule()
    def repeat(self) -> None:
        self._accept()

    @_while_open
    @rule(domain=st.sampled_from(_DOMAINS), authorities=_AUTHORITIES)
    def set_bundle(self, domain: str, authorities: frozenset[int]) -> None:
        self.trust_bundles[domain] = authorities
        self._accept()

    @_while_open
    @rule(domain=st.sampled_from(_FEDERATED))
    def remove_bundle(self, domain: str) -> None:
        self.trust_bundles.pop(domain, None)
        self._accept()

    @_while_open
    @rule(bundles=_BUNDLES)
    def replace_bundles(self, bundles: _Bundles) -> None:
        self.trust_bundles = dict(bundles)
        self._accept()

    @_while_open
    @rule(how=st.sampled_from(['end', 'UNAVAILABLE', 'INTERNAL']), times=st.integers(1, 8))
    def disconnect(self, how: str, times: int = 1) -> None:
        for _ in range(times):
            self._fail(StopIteration() if how == 'end' else _RpcError(how))

    # Characterization: today a denial is one more error to retry, and the source keeps what it
    # held. Whether it should is undecided.
    @_while_open
    @rule()
    def deny(self) -> None:
        self._fail(_RpcError('PERMISSION_DENIED'))

    # Characterization: today a response that can't be processed closes the source. Whether it
    # should keep the last accepted response instead is undecided.
    @_may_end
    @rule(domain=st.sampled_from(_DOMAINS), content=st.sampled_from([b'', b'malformed']))
    def malformed_bundle(self, domain: str, content: bytes) -> None:
        """Sends a malformed bundle together with a valid change in another one."""
        contents = self._contents_with_change(_FEDERATED[0] if domain == _OWN else _OWN)
        self._end(self._response({**contents, domain: content}))

    @_may_end
    @rule(code=st.sampled_from(['INVALID_ARGUMENT', 'CANCELLED']))
    def unretryable_error(self, code: str) -> None:
        self._end(_RpcError(code))

    @precondition(lambda self: self.closed or self.events >= self.lasts)
    @rule()
    def close(self) -> None:
        """Closes the source, while the agent's next response is on its way, or closes it again."""
        self.agent.on_its_way = self._accepted_response()
        self.source.close()
        self.agent.settle()
        self.closed = True
        self._check()

    def teardown(self) -> None:
        if hasattr(self, 'source'):
            self.source.close()
        self.client.close()

    # Sending an event and comparing.

    def _accept(self) -> None:
        self.agent.send(self._accepted_response())
        self.agent.settle()
        self.failures = 0
        # Characterization for an unchanged response: the documentation promises a notification
        # for an update, and doesn't say whether that is one.
        self.notifications.append(self._expected())
        self._check()

    def _fail(self, error: Exception) -> None:
        self.agent.send(error)
        self.agent.settle()
        self._expect_wait()
        self._check()

    # Characterization: today closure itself doesn't notify. The documentation doesn't say.
    def _end(self, event: Union[_Response, Exception]) -> None:
        self.agent.send(event)
        self.agent.settle()
        self.closed = True
        self._check()

    def _expect_wait(self) -> None:
        # The defaults of RetryPolicy.
        self.waits.append(min(0.1 * 2**self.failures, 5))
        self.failures += 1

    def _expected(self) -> dict[str, object]:
        bundles = {
            domain: (domain, self._expected_authorities(authorities))
            for domain, authorities in self.trust_bundles.items()
        }
        return {
            'listed': [bundles[domain] for domain in sorted(bundles)],
            'looked up': {domain: bundles.get(domain) for domain in _DOMAINS},
        }

    def _shown_bundles(self, listed: Iterable[Any]) -> dict[str, object]:
        def show(bundle: Any) -> tuple[str, object]:
            return bundle.trust_domain.name, self._shown_authorities(bundle)

        found = {
            domain: self.source.get_bundle_for_trust_domain(TrustDomain(domain))
            for domain in _DOMAINS
        }
        return {
            'listed': sorted(map(show, listed), key=lambda shown: shown[0]),
            'looked up': {
                domain: None if bundle is None else show(bundle)
                for domain, bundle in found.items()
            },
        }

    def _on_update(self) -> None:
        self.received_notifications.append(
            'closed' if self.source.is_closed() else self._shown()
        )

    def _check(self) -> None:
        self.events += 1
        assert self.source.is_closed() == self.closed
        if self.closed:
            with pytest.raises(self.closed_error):
                self._shown()
            for domain in _DOMAINS:
                with pytest.raises(self.closed_error):
                    self.source.get_bundle_for_trust_domain(TrustDomain(domain))
        else:
            assert self._shown() == self._expected()
        # One for each accepted response, which the source already showed, and no other.
        assert self.received_notifications == self.notifications
        assert self.agent.is_watched() == (not self.closed)
        assert self.cancel_handler.waits == self.waits


class _X509SourceMachine(_SourceMachine):
    source: X509Source
    closed_error = X509SourceError

    @_while_open
    @rule(svids=_SVIDS)
    def set_svids(self, svids: list[int]) -> None:
        self.svids = svids
        self._accept()

    # Characterization, like malformed_bundle.
    @_may_end
    @rule(field=st.sampled_from(['x509_svid', 'x509_svid_key']))
    def malformed_svid(self, field: str) -> None:
        response = self._response(self._contents_with_change(_FEDERATED[0]))
        setattr(response.svids[-1], field, b'malformed')
        self._end(response)

    @_may_end
    @rule()
    def no_svids(self) -> None:
        response = self._response(self._contents_with_change(_FEDERATED[0]))
        del response.svids[:]
        self._end(response)

    def _new_source(self) -> X509Source:
        return X509Source(self.client, timeout_in_seconds=_TIMEOUT)

    def _content(self, domain: str, authorities: frozenset[int]) -> bytes:
        return b''.join(_der(_ROOTS[domain][index]) for index in authorities)

    def _response(self, contents: Mapping[str, bytes]) -> workload_pb2.X509SVIDResponse:
        return workload_pb2.X509SVIDResponse(
            svids=[
                workload_pb2.X509SVID(
                    x509_svid=_der(_LEAVES[index]),
                    x509_svid_key=_SVID_KEYS[index].private_bytes(
                        serialization.Encoding.DER,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    ),
                    bundle=contents[_OWN],
                )
                for index in self.svids
            ],
            federated_bundles={
                domain: content for domain, content in contents.items() if domain != _OWN
            },
        )

    def _expected(self) -> dict[str, object]:
        # The first SVID is the default one, the only one that the source shows.
        index = self.svids[0]
        return {'svids': [{'chain': [index], 'key': index}], **super()._expected()}

    def _shown(self) -> dict[str, object]:
        context = self.source.get_x509_context()
        keys: list[object] = [key.public_key() for key in _SVID_KEYS]
        svids = [
            {
                'chain': [_LEAVES.index(certificate) for certificate in svid.cert_chain],
                'key': keys.index(svid.private_key.public_key()),
            }
            for svid in context.x509_svids
        ]
        return {'svids': svids, **self._shown_bundles(context.x509_bundle_set.bundles)}

    def _expected_authorities(self, authorities: frozenset[int]) -> object:
        return authorities

    def _shown_authorities(self, bundle: X509Bundle) -> object:
        roots = _ROOTS[bundle.trust_domain.name]
        return {roots.index(authority) for authority in bundle.x509_authorities}


class _JwtSourceMachine(_SourceMachine):
    source: JwtSource
    closed_error = JwtSourceError

    @_while_open
    @rule(domain=st.sampled_from(_DOMAINS))
    def empty_bundle(self, domain: str) -> None:
        self.trust_bundles[domain] = frozenset()  # valid: a JWK Set without keys
        self._accept()

    @_while_open
    @rule()
    def remove_all_bundles(self) -> None:
        self.trust_bundles = {}
        self._accept()

    def _new_source(self) -> JwtSource:
        return JwtSource(self.client, timeout_in_seconds=_TIMEOUT)

    def _content(self, domain: str, authorities: frozenset[int]) -> bytes:
        keys = _KEYS[domain]
        jwks = [_jwk(keys[index].public_key(), str(index)) for index in authorities]
        return json.dumps({'keys': jwks}).encode()

    def _response(self, contents: Mapping[str, bytes]) -> workload_pb2.JWTBundlesResponse:
        return workload_pb2.JWTBundlesResponse(bundles=contents)

    def _shown(self) -> dict[str, object]:
        return self._shown_bundles(self.source.bundles)

    # Both by key ID.
    def _expected_authorities(self, authorities: frozenset[int]) -> object:
        return {str(index): index for index in authorities}

    def _shown_authorities(self, bundle: JwtBundle) -> object:
        keys: list[object] = [key.public_key() for key in _KEYS[bundle.trust_domain.name]]
        return {key_id: keys.index(key) for key_id, key in bundle.jwt_authorities.items()}


_MACHINES = (_X509SourceMachine, _JwtSourceMachine)


@pytest.mark.parametrize('machine', _MACHINES)
def test_source_matches_the_model(machine: type[_SourceMachine]) -> None:
    run_state_machine_as_test(machine, settings=_SETTINGS)  # type: ignore[no-untyped-call]


# Sequences worth keeping. Every call compares the source with the model.


@pytest.fixture(params=_MACHINES)
def state(request: pytest.FixtureRequest) -> Iterator[_SourceMachine]:
    machine: _SourceMachine = request.param()
    yield machine
    machine.teardown()


def test_bundle_missing_from_a_response_is_dropped(state: _SourceMachine) -> None:
    state.open(bundles={'own.test': frozenset({0}), 'fed1.test': frozenset({0})})
    state.remove_bundle(domain='fed1.test')


def test_authority_missing_from_a_response_is_dropped(state: _SourceMachine) -> None:
    state.open(bundles={'own.test': frozenset({0, 1})})
    state.set_bundle(domain='own.test', authorities=frozenset({1}))


def test_response_that_only_adds_a_federated_bundle_is_applied(state: _SourceMachine) -> None:
    state.open(bundles={'own.test': frozenset({0})})
    state.set_bundle(domain='fed1.test', authorities=frozenset({0}))


def test_malformed_federated_bundle_rejects_the_whole_response(state: _SourceMachine) -> None:
    # The response also has a valid change in the bundle of own.test.
    state.open(bundles={'own.test': frozenset({0})})
    state.malformed_bundle(domain='fed1.test', content=b'malformed')


def test_unchanged_response_resets_the_backoff(state: _SourceMachine) -> None:
    state.open(bundles={'own.test': frozenset({0})})
    state.disconnect(how='end', times=2)
    state.repeat()
    state.disconnect(how='UNAVAILABLE', times=1)


def test_response_on_its_way_at_closure_is_discarded(state: _SourceMachine) -> None:
    state.open(bundles={'own.test': frozenset({0})})
    state.close()
