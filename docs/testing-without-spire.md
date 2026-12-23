# Testing without SPIRE

How to test your use of `spiffe` and `spiffe-tls` with `pytest` alone, without a SPIRE agent:

| To test | You need |
| --- | --- |
| [An authorization rule](#an-authorization-rule) | A test certificate |
| [JWT-SVID validation](#jwt-svid-validation) | [A fake agent](#a-fake-agent) |
| [An mTLS connection](#an-mtls-connection) | [Test certificates](#an-authorization-rule) and the fake agent |
| [Changes after startup](#changes-after-startup), such as a rotation | The same as for mTLS |

These tests cover your code and its configuration, not your SPIRE deployment: see
[What these tests don't cover](#what-these-tests-dont-cover).

The Python blocks are one test file. Copy them in this order into, for example, `test_identity.py`, or only the
sections you need and those that the table names for them. The last section also needs the mTLS one. The parts marked
"Your service's code" are examples: import your own instead. CI runs the file as shown. It works with `spiffe` 0.4.2,
`spiffe-tls` 0.5.2 and the `main` branch, and needs only these packages and their dependencies. For JWT-SVIDs alone,
leave out `spiffe-tls`:

```bash
pip install pytest spiffe spiffe-tls
pytest -q test_identity.py
```

## An authorization rule

An `authorize_fn` is a function that takes a certificate, so you can call it without a connection. This class issues the
certificates:

```python
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from spiffe import SpiffeId, X509Svid


class Ca:
    """Test only: a certificate authority."""

    def __init__(self) -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test CA')])
        self.certificate = self._sign(self._name, self._key, is_ca=True)

    def issue(self, spiffe_id: str) -> X509Svid:
        key = ec.generate_private_key(ec.SECP256R1())
        uri = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)])
        leaf = self._sign(x509.Name([]), key, uri, is_ca=False)
        return X509Svid(SpiffeId(spiffe_id), [leaf], key)

    def _sign(
        self,
        subject: x509.Name,
        key: ec.EllipticCurvePrivateKey,
        *extensions: x509.ExtensionType,
        is_ca: bool,
    ) -> x509.Certificate:
        key_usage = x509.KeyUsage(
            digital_signature=not is_ca,
            key_cert_sign=is_ca,
            crl_sign=is_ca,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        )
        now = datetime.now(timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(hours=1))
        )
        for extension in (x509.BasicConstraints(is_ca, None), key_usage, *extensions):
            builder = builder.add_extension(extension, critical=True)
        return builder.sign(self._key, hashes.SHA256())
```

The test calls the rule with certificates that differ only in their SPIFFE ID:

```python
import pytest
from OpenSSL import crypto
from spiffe import TrustDomain


# Your service's code: accepts the workloads of example.org under /api/.
def authorize_api_workloads(certificate: crypto.X509) -> bool:
    # spiffe-tls has authenticated the peer: the certificate has one URI, its SPIFFE ID.
    extensions = certificate.to_cryptography().extensions
    names = extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    spiffe_id = SpiffeId(names.get_values_for_type(x509.UniformResourceIdentifier)[0])
    in_domain = spiffe_id.trust_domain == TrustDomain('example.org')
    return in_domain and spiffe_id.path.startswith('/api/')


@pytest.mark.parametrize(
    ('spiffe_id', 'accepted'),
    [
        ('spiffe://example.org/api/orders', True),
        ('spiffe://example.org/billing', False),
        # The same path in another trust domain is another workload.
        ('spiffe://other.example/api/orders', False),
    ],
)
def test_authorizes_only_the_api_workloads(spiffe_id: str, accepted: bool) -> None:
    certificate = crypto.X509.from_cryptography(Ca().issue(spiffe_id).leaf)
    assert authorize_api_workloads(certificate) is accepted
```

## A fake agent

`X509Source` and `JwtSource` get their data from the Workload API. This block serves that API on a Unix socket in a
temporary directory. Copy it as it is.

Don't use it outside tests: it gives a private key to any process that connects.

```python
import tempfile
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial

import grpc

TIMEOUT = 10.0  # Seconds. The limit of each wait.


class FakeAgent:
    """Test only: gives the same answers to every process that connects."""

    def __init__(self, address: str, answers: dict[str, bytes | grpc.StatusCode]) -> None:
        self.address = address
        self._answers = answers
        self._changed = threading.Condition()

    def send(self, **answers: bytes | grpc.StatusCode) -> None:
        """Replaces answers, also on open streams. A status code ends the stream."""
        with self._changed:
            self._answers.update(answers)
            self._changed.notify_all()

    def stream(
        self, method: str, request: bytes, context: grpc.ServicerContext
    ) -> Iterator[bytes]:
        context.add_callback(self.send)  # Wakes the wait below when the stream ends.
        sent = None
        while True:
            with self._changed:
                self._changed.wait_for(
                    lambda: self._answers[method] is not sent or not context.is_active()
                )
                answer = self._answers[method]
            if not context.is_active():
                return
            if isinstance(answer, grpc.StatusCode):
                context.abort(answer, 'sent by the test')
            yield answer
            sent = answer


@contextmanager
def fake_agent(**answers: bytes | grpc.StatusCode) -> Iterator[FakeAgent]:
    """Runs an agent that serves these Workload API methods."""
    with (
        # Not pytest's tmp_path: a Unix socket path is limited to about 100 bytes.
        tempfile.TemporaryDirectory(prefix='spiffe') as directory,
        # Each open source takes one thread.
        ThreadPoolExecutor(max_workers=8) as threads,
    ):
        agent = FakeAgent(f'unix:{directory}/agent.sock', answers)
        api = grpc.method_handlers_generic_handler(
            'SpiffeWorkloadAPI',
            {
                method: grpc.unary_stream_rpc_method_handler(partial(agent.stream, method))
                for method in answers
            },
        )
        server = grpc.server(threads, handlers=[api])
        server.add_insecure_port(agent.address)
        server.start()
        try:
            yield agent
        finally:
            server.stop(grace=None).wait(TIMEOUT)


def field(number: int, value: bytes) -> bytes:
    """Encodes a string, bytes or message field of a protobuf message."""
    size, prefix = len(value), [number << 3 | 2]
    while size > 127:
        prefix.append(size & 127 | 128)
        size >>= 7
    return bytes([*prefix, size]) + value
```

## JWT-SVID validation

The code under test here is `authorize_caller` from the
[`spiffe` README](../spiffe/README.md#validate-a-token-you-receive):

```python
from spiffe import JwtSource, JwtSvid, SpiffeId
from spiffe.errors import PySpiffeError


# Your service's code.
def authorize_caller(token: str, audience: str, allowed: SpiffeId, source: JwtSource) -> None:
    """Raises PermissionError unless token is valid for audience and its SPIFFE ID is allowed."""
    # Outside the try block: a closed source raises JwtSourceError, which isn't a bad token.
    bundle = source.get_bundle_for_trust_domain(allowed.trust_domain)
    if bundle is None:
        raise PermissionError(f'no JWT bundle for {allowed.trust_domain}')

    # Authenticate: check the signature, the audience and the validity times.
    try:
        caller = JwtSvid.parse_and_validate(token, bundle, {audience})
    except PySpiffeError as err:
        raise PermissionError(f'invalid JWT-SVID: {err}') from err

    # Authorize: a valid token can come from any workload in the trust domain.
    if caller.spiffe_id != allowed:
        raise PermissionError(f'{caller.spiffe_id} is not allowed')
```

The test signs its own tokens, and the fake agent serves the public key as the JWT bundle:

```python
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa


class JwtAuthority:
    """Test only: issues JWT-SVIDs for the trust domain example.org."""

    def __init__(self) -> None:
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def token(self, spiffe_id: str, audience: str) -> str:
        claims = {'sub': spiffe_id, 'aud': [audience], 'exp': int(time.time()) + 300}
        return jwt.encode(claims, self._key, algorithm='RS256', headers={'kid': 'test'})

    def bundles(self) -> bytes:
        """Returns the answer to FetchJWTBundles."""
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self._key.public_key()))
        jwks = {'keys': [{**key, 'kid': 'test', 'use': 'jwt-svid'}]}
        bundle = field(1, b'spiffe://example.org') + field(2, json.dumps(jwks).encode())
        return field(1, bundle)


def test_accepts_only_the_allowed_caller_and_audience() -> None:
    authority = JwtAuthority()
    with (
        fake_agent(FetchJWTBundles=authority.bundles()) as agent,
        JwtSource(socket_path=agent.address, timeout_in_seconds=TIMEOUT) as source,
    ):

        def authorize(
            spiffe_id: str, audience: str, issuer: JwtAuthority = authority
        ) -> None:
            token = issuer.token(spiffe_id, audience)
            allowed = SpiffeId('spiffe://example.org/frontend')
            authorize_caller(token, 'https://api.example.org', allowed, source)

        authorize('spiffe://example.org/frontend', 'https://api.example.org')

        # A token that the trust domain's authority didn't sign.
        with pytest.raises(PermissionError, match='(?i)invalid JWT-SVID: .*signature'):
            authorize('spiffe://example.org/frontend', 'https://api.example.org', JwtAuthority())

        # A token for another service.
        with pytest.raises(PermissionError, match='(?i)invalid JWT-SVID: .*audience'):
            authorize('spiffe://example.org/frontend', 'https://billing.example.org')

        # A valid token of another workload.
        with pytest.raises(PermissionError, match='spiffe://example.org/other is not allowed'):
            authorize('spiffe://example.org/other', 'https://api.example.org')
```

## An mTLS connection

The code under test is the configuration of each side, and above all its `authorize_fn`:

```python
from OpenSSL import SSL
from spiffe import SpiffeId, X509Source
from spiffetls import ListenOptions, dial, listen
from spiffetls.mode import ServerTlsMode
from spiffetls.tlsconfig.authorize import authorize_id


# Your service's code: a client that accepts only the server /api.
def connect_to_api(address: str, source: X509Source) -> SSL.Connection:
    server = SpiffeId('spiffe://example.org/api')
    # With spiffe-tls 0.5.3 or later, also pass timeout=10.0.
    return dial(address, source, authorize_fn=authorize_id(server))


# Your service's code: a server that accepts only the client /frontend.
def listen_for_frontend(address: str, source: X509Source) -> SSL.Connection:
    client = SpiffeId('spiffe://example.org/frontend')
    options = ListenOptions(tls_mode=ServerTlsMode.MTLS, authorize_fn=authorize_id(client))
    return listen(address, source, options)
```

The tests keep this configuration and change the SPIFFE ID that the agent gives to one side:

```python
from collections.abc import Callable
from concurrent.futures import Future, wait
from contextlib import closing
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from spiffetls.errors import TLSConnectionError

API = 'spiffe://example.org/api'
FRONTEND = 'spiffe://example.org/frontend'
OTHER = 'spiffe://example.org/other'


def x509_svid(ca: Ca, spiffe_id: str) -> bytes:
    """Returns the answer to FetchX509SVID: a new X.509-SVID, with ca as the bundle."""
    svid = ca.issue(spiffe_id)
    der = serialization.Encoding.DER
    key = svid.private_key.private_bytes(
        der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return field(
        1,
        field(1, spiffe_id.encode())
        + field(2, svid.leaf.public_bytes(der))
        + field(3, key)
        + field(4, ca.certificate.public_bytes(der)),
    )


def x509_source(agent: FakeAgent) -> X509Source:
    return X509Source(socket_path=agent.address, timeout_in_seconds=TIMEOUT)


def in_background(call: Callable[[], Any]) -> Future[Any]:
    """Runs call on a daemon thread, so that pytest can exit even if it hangs."""
    future: Future[Any] = Future()

    def run() -> None:
        try:
            future.set_result(call())
        except BaseException as error:
            future.set_exception(error)

    threading.Thread(target=run, daemon=True).start()
    return future


def connect(client_id: str, server_id: str) -> tuple[Future[bytes], Future[None]]:
    """Connects a client and a server with these SPIFFE IDs. Returns both results."""
    ca = Ca()
    with (
        fake_agent(FetchX509SVID=x509_svid(ca, client_id)) as client_agent,
        fake_agent(FetchX509SVID=x509_svid(ca, server_id)) as server_agent,
        x509_source(client_agent) as client_source,
        x509_source(server_agent) as server_source,
        closing(listen_for_frontend('127.0.0.1:0', server_source)) as listener,
    ):
        listener.settimeout(TIMEOUT)  # For accept().
        host, port = listener.getsockname()

        def serve() -> None:
            connection, _ = listener.accept()
            with closing(connection):
                connection.do_handshake()
                connection.sendall(b'hello')

        def call() -> bytes:
            with closing(connect_to_api(f'{host}:{port}', client_source)) as connection:
                return connection.recv(1024)

        client, server = in_background(call), in_background(serve)
        _, pending = wait([client, server], timeout=TIMEOUT)
        assert not pending, 'the TLS connection did not finish in time'
        return client, server


def test_client_and_server_accept_each_other() -> None:
    client, server = connect(FRONTEND, API)
    server.result(timeout=0)
    assert client.result(timeout=0) == b'hello'


def test_client_rejects_another_server() -> None:
    client, _ = connect(FRONTEND, OTHER)
    with pytest.raises(TLSConnectionError) as rejection:
        client.result(timeout=0)
    assert 'certificate verify failed' in str(rejection.value.__cause__)


def test_server_rejects_another_client() -> None:
    _, server = connect(OTHER, API)
    with pytest.raises(SSL.Error, match='certificate verify failed'):
        server.result(timeout=0)
```

These tests show that a peer with another SPIFFE ID is rejected, not why: `certificate verify failed` is also the error
for an unknown authority, or for an `authorize_fn` that raises. Keep the accepted case next to them, so that a mistake in
the test setup fails there, and issue both certificates from one `Ca`.

Check a rejection on the side that decides. In TLS 1.3 the client finishes its handshake before the server checks the
client's certificate, so `dial` succeeds for a rejected client, which gets its error only when it reads.

If you issue certificates another way, two mistakes are easy to make:

- The leaf has no basic constraints extension, which has to say that it isn't a CA. The source doesn't open, and
  `X509SourceError` ends with `Leaf certificate must have BasicConstraints extension`.
- The leaf has the same subject as its issuer. The source opens, but every handshake fails with
  `certificate verify failed`, because OpenSSL takes the leaf for a self-signed certificate.

To test a whole service, start it with `SPIFFE_ENDPOINT_SOCKET` set to the `address` of a fake agent. Give your test
client a source from a second fake agent, with an SVID from the same `Ca`.

## Changes after startup

`FakeAgent.send` changes what the agent answers while the source runs. A new X.509-SVID is a rotation, and
`INVALID_ARGUMENT` is an error that closes the source for good:

```python
import time


def wait_until(condition: Callable[[], bool]) -> None:
    deadline = time.monotonic() + TIMEOUT
    while not condition():
        assert time.monotonic() < deadline, 'the source did not change in time'
        time.sleep(0.01)


def test_follows_a_rotation_and_closes_on_an_error() -> None:
    ca = Ca()
    with fake_agent(FetchX509SVID=x509_svid(ca, API)) as agent, x509_source(agent) as source:
        first = source.get_x509_context().default_svid.leaf

        # Another certificate for the same SPIFFE ID.
        agent.send(FetchX509SVID=x509_svid(ca, API))
        wait_until(lambda: source.get_x509_context().default_svid.leaf != first)

        agent.send(FetchX509SVID=grpc.StatusCode.INVALID_ARGUMENT)
        wait_until(source.is_closed)
```

After each `wait_until`, assert what your service does in that state, for example that its health check fails once the
source is closed.

## What these tests don't cover

- **SPIRE itself:** attestation, registration entries, the agent's configuration and access to its socket. The fake
  gives the identity you choose to whoever connects.
- **Real certificates:** the fake's are valid for an hour and have no intermediates, and nothing rotates until the test
  says so.
- **An agent that stops answering, or denies the workload** after startup.
- **The rest of the Workload API:** the fake serves only the methods you give it, and only the streaming ones.
  `JwtSource.fetch_svid` fails with it.

Before you deploy, also test your service against SPIRE.
