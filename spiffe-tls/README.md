# `spiffe-tls` package (experimental)

TLS and mutual TLS (mTLS) with [SPIFFE](https://spiffe.io) identities, built on
[pyOpenSSL](https://pypi.org/project/pyOpenSSL/). The
[X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) and trust bundles come from an
`X509Source` of the [`spiffe`](https://pypi.org/project/spiffe/) package, which keeps them current as they rotate.

The package is experimental and part of [py-spiffe](https://github.com/HewlettPackard/py-spiffe).
It requires Python 3.10 or later, and CI tests it with Python 3.10 to 3.15 on Linux x86_64.

## Key Features

- TLS connections with SPIFFE ID validation.
- Mutual TLS (MTLS) support for authenticated client-server communication.
- Customizable server and client TLS configurations.
- SSL context for synchronous HTTP clients, with automatic certificate refresh.

## Quick Start

For `spiffe-tls` 0.5.2, follow
[its README](https://github.com/HewlettPackard/py-spiffe/blob/spiffe-tls-v0.5.2/spiffe-tls/README.md#quick-start).

### Server Setup

This snippet creates an mTLS listener and accepts one connection, only from the given client SPIFFE ID. It leaves out
the accept loop, reading from and writing to the connection, and error handling: `do_handshake()` runs the TLS handshake
and raises `OpenSSL.SSL.Error` if the client is rejected. Neither `accept()` nor `do_handshake()` has a timeout, so a
client that stalls blocks the thread that serves it.

```python
# Create a TLS server with SPIFFE-based MTLS
# Needs spiffe-tls 0.5.3 or later
from spiffe import SpiffeId, X509Source
from spiffetls import ListenOptions, listen
from spiffetls.mode import ServerTlsMode
from spiffetls.tlsconfig.authorize import authorize_id

with X509Source(timeout_in_seconds=30) as x509_source:
    options = ListenOptions(
        tls_mode=ServerTlsMode.MTLS,
        authorize_fn=authorize_id(SpiffeId("spiffe://example.org/client-service")),
    )
    with listen("localhost:8443", x509_source, options) as listener:
        conn, _ = listener.accept()
        with conn:
            conn.do_handshake()
            ...  # serve the authenticated connection
```

Leaving the `with` block closes the listener and ends its subscription to the `X509Source`. Connections it accepted stay
open, so each needs its own `with` block or `close()`.

### Client Connection

This snippet connects to a server that must present the given SPIFFE ID. It leaves out reading from and writing to
the connection. `timeout` bounds connecting and the TLS handshake together. When it expires, `dial` raises
`DialTimeoutError` from `spiffetls.errors`, a `TimeoutError` that `except ConnectionError` doesn't catch. The timeout
doesn't cover DNS resolution or reads and writes on the returned connection, and `conn.settimeout()` gives non-blocking
I/O with pyOpenSSL, not a timeout.

```python
# Establish a secure connection to a TLS server
# Needs spiffe-tls 0.5.3 or later
from spiffe import SpiffeId, X509Source
from spiffetls import dial
from spiffetls.tlsconfig.authorize import authorize_id

with X509Source(timeout_in_seconds=30) as x509_source:
    with dial(
        "localhost:8443",
        x509_source,
        authorize_fn=authorize_id(SpiffeId("spiffe://example.org/server")),
        timeout=10.0,
    ) as conn:
        ...  # use the connection
```

`dial` and `accept()` return a `TLSConnection`. Leaving its `with` block closes it. If the block didn't raise, the exit
first tries to send TLS `close_notify`, without blocking. After an exception it sends none, so a truncated exchange
doesn't look complete to the peer. Calling `close()` yourself never sends it.

### Using with Standard HTTP Libraries

`SpiffeSSLContext` can replace an `ssl.SSLContext` only in clients that call its `wrap_socket` method, such as
synchronous `httpx`, which takes it as `verify`. It doesn't support asyncio, which needs `wrap_bio`: `httpx.AsyncClient`
fails with `AttributeError: 'SpiffeSSLContext' object has no attribute 'wrap_bio'`. In an asyncio application, run the
synchronous client in a worker thread, for example with `asyncio.to_thread`.

This snippet authenticates the server but accepts any SPIFFE ID from a trusted trust domain, and doesn't check the
hostname: `SpiffeSSLContext` takes no `authorize_fn`. A client that requires a particular SPIFFE ID should use
[`dial`](#client-connection) with `authorize_fn`. `httpx` isn't a dependency of `spiffe-tls`; install it separately
(`pip install httpx`).

```python
# Use SPIFFE authentication with httpx
import httpx
from spiffe import X509Source
from spiffetls import SpiffeSSLContext

with (
    X509Source(timeout_in_seconds=30) as x509_source,
    # Accepts any SPIFFE ID from a trusted domain.
    # Use dial() with authorize_fn to require a specific peer.
    httpx.Client(verify=SpiffeSSLContext(x509_source)) as client,
):
    response = client.get("https://service.example.org/data")
    response.raise_for_status()
```

The write timeout of `httpx`, 5 seconds by default, covers each part of an upload that the socket accepts, not the whole
upload. If a part takes longer, for example over a slow link, `httpx` raises `httpx.WriteTimeout`. Set a longer timeout
with `timeout=httpx.Timeout(5.0, write=60.0)`.

`SpiffeSSLContext` follows the `X509Source` as X.509-SVIDs and bundles rotate. Each update builds a new context for new
connections; connections that already exist keep theirs.

### Peer Authentication

Whenever a peer certificate is verified, `listen`, `dial`, and `SpiffeSSLContext` require it to be an X509-SVID:

- The leaf has exactly one URI SAN, a SPIFFE ID with a non-root path. It is not a CA certificate and does not have the
  `keyCertSign` or `cRLSign` key usage.
- Its chain validates against the `X509Source`'s current bundle for the trust domain of that SPIFFE ID. No other
  trust domain's bundle and no system root can authenticate it.

Verification runs in two passes, and both must succeed. OpenSSL first checks the chain against the context's store,
which holds the authorities of all current bundles. The chain must then validate against the bundle of the peer's
trust domain alone. An unrelated bundle never authenticates a peer. It can affect which chain OpenSSL builds,
for example by supplying an intermediate the peer did not send, but that chain must still validate against the
peer's own bundle. It can also make a valid peer fail. For example, if another trust domain's bundle holds a cross-signed variant of the peer's
intermediate, OpenSSL may build the path through it, and the second pass then lacks the peer's own intermediate. This
fails closed. The owner of any bundle in the source can cause such rejections on purpose, because a cross-signed
variant needs only the public certificate of the other domain's intermediate. Peers are still never accepted for a
trust domain whose bundle does not validate their chain.

Handshakes that verify a peer certificate fail if the source is closed or has failed. A server that does not require a
client certificate (`ServerTlsMode.TLS`, or `ssl.CERT_OPTIONAL` on `SpiffeSSLContext`) still completes handshakes with
clients that present none, because there is no certificate to verify.

The `TLS_WEB` and `MTLS_WEB` modes and `use_system_trusted_cas` are deprecated. Using any of them emits a
`FutureWarning` and has no effect on which peers are accepted: `ClientTlsMode.TLS_WEB` in `dial`,
`ServerTlsMode.MTLS_WEB` in `listen`, and `use_system_trusted_cas=True` in `create_ssl_context` and `SpiffeSSLContext`.
Use a standard `ssl.SSLContext` to connect to web PKI services.

`SpiffeSSLContext` does not check hostnames or require a particular SPIFFE ID: it accepts any valid X509-SVID. Setting
its `verify_mode` to `ssl.CERT_NONE` disables peer verification. Its `verify_flags` apply to the first pass only. The
check against the peer's trust domain bundle uses default flags.

### Session Resumption

Servers built with `listen`, `SpiffeSSLContext` or `create_ssl_context` don't resume TLS sessions: the package
disables session tickets and the session cache on every context it builds. Every handshake is a full one, so peer
verification and `authorize_fn` apply to each handshake as configured. A resumed handshake would skip them, including
the check that the peer's certificate has not expired. This holds for TLS 1.2 and TLS 1.3, also when a session ID
context is set on the context.

An application that turns the session cache back on and sets a session ID context on a context from `listen` or
`create_ssl_context` makes resumption possible again, and resumed handshakes then skip peer verification and
`authorize_fn`. Their API documentation says when such a change is possible and how long it lasts. With pyOpenSSL 26.2
and later, the change raises `ValueError` on the context of a listener from `listen`, which has created a connection by
the time `listen` returns.

Without resumption, every connection costs a full handshake, with one more round trip on TLS 1.2 than a resumed one.
If clients connect often, reuse connections, for example with HTTP keep-alive or a connection pool.

### Credential Rotation

`listen` and `SpiffeSSLContext` follow the `X509Source`: on every update they build a complete new context (key,
chain, bundles, verification and options) and use it for new connections. Connections that already exist keep the
context they were created with. `dial` builds one context per call and does not follow later updates.

The context of the listener returned by `listen` is therefore a snapshot of one generation. With pyOpenSSL 26.2 and
later, `listen` has already created a connection from that context when it returns, so a setting applied to
`listener.get_context()` (for example `set_min_proto_version`, `set_alpn_select_callback` or `set_cipher_list`) raises
`ValueError`. With earlier versions the setting applies, but it doesn't carry over to the next generation. A
`SpiffeSSLContext` applies the settings made through its own properties and methods (verify mode and flags, ciphers,
ALPN protocols, options and TLS versions) to every new context, so use it for those settings. It has no ALPN selection
callback and no `authorize_fn`.

In a process forked after the `X509Source` was created, for example by a preforking server, the source doesn't update.
New connections keep using the old SVID and bundles, or block indefinitely, even with a `timeout`.
[Create the source in the process that uses it](https://github.com/HewlettPackard/py-spiffe/blob/main/spiffe/README.md#preforking-servers-and-multiprocessing).

`create_ssl_context` is deprecated: it emits a `FutureWarning` and will be removed in a future release. It returns one
context that is updated in place when the source changes, and pyOpenSSL 26.2 and later refuse to change a context once
a connection has been created from it. With those versions, the `X509Source` still takes each update and returns the
new SVID, but the context stops installing rotated SVIDs after its first connection and keeps presenting its previous
SVID. For each update, the `X509Source` logs `An error occurred while notifying a subscriber: Context has already been
used to create a Connection, it cannot be mutated again` at ERROR. Peers keep receiving the previous SVID, and
handshakes fail once it expires. Authorities added to the bundles are still added to the context's trust store.
With earlier pyOpenSSL versions updates apply, but the chain accumulates intermediates across updates, a replaced SVID
of another key type can stay presentable, and an update can overlap with threads that create connections from it.

To migrate, use `listen` for a server, `dial` for a client connection, and `SpiffeSSLContext` for a context that you
pass to a synchronous HTTP client. `SpiffeSSLContext` takes no `authorize_fn` and accepts any peer with a valid
X509-SVID. A client that requires a particular SPIFFE ID should use `dial` with `authorize_fn`. In `spiffe-tls` 0.3.2 to
0.4.1, `listen` and `SpiffeSSLContext` also update their context in place and stop rotating the same way with pyOpenSSL
26.2 or later: upgrade to 0.5.x.

### Authorization Functions

The package supports authorization functions that restrict which authenticated peers are accepted:

- `authorize_any()`: Accepts any SPIFFE ID.
- `authorize_id()`: Validates a specific SPIFFE ID.
- `authorize_one_of()`: Allows any ID from a set of allowed SPIFFE IDs.
- `authorize_member_of()`: Permits any ID from a specific trust domain.

An authorization function runs only for a peer that has already been authenticated. Only a return value of `True`
accepts the peer. Any other value, or an exception, rejects it.

## Testing

[Testing without SPIRE](https://github.com/HewlettPackard/py-spiffe/blob/main/docs/testing-without-spire.md) shows how
to test your integration, including which peers it rejects, with `pytest` alone.

## Contributing

We welcome contributions to the `spiffe-tls` package! Please see
our [contribution guidelines](https://github.com/HewlettPackard/py-spiffe/blob/main/CONTRIBUTING.md) for more
details. For feedback and issues, please submit them through
the [GitHub issue tracker](https://github.com/HewlettPackard/py-spiffe/issues).
