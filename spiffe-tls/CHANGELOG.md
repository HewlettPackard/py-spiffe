# Changelog

## [Unreleased]

### Added

- **`dial` timeout:** `dial` takes an optional keyword-only `timeout` in seconds that bounds building the context, connecting and the TLS handshake together. When it expires, `dial` closes its socket and raises `spiffetls.errors.DialTimeoutError`, a `TimeoutError` (not a `ConnectionError`). DNS resolution isn't bounded, and the returned connection has no timeout. `timeout` takes precedence over `socket.setdefaulttimeout()`. Without `timeout`, `dial` behaves as before.
- **Context managers:** `dial` now returns a `TLSConnection` and `listen` a `TLSListener`, whose `accept()` returns `TLSConnection`s. Both are subclasses of `OpenSSL.SSL.Connection` that work with `with` and close when the block ends. A connection first tries to send `close_notify`, without blocking, unless the block raised. Existing code that calls `close()` needs no change.

### Changed

- **Documentation:** With pyOpenSSL 26.2 or later, a setting applied to `listener.get_context()` (for example `set_min_proto_version`, `set_alpn_select_callback` or `set_cipher_list`) raises `ValueError`, because `listen` has already created a connection from that context. Earlier versions applied the setting, but it didn't carry over to the next context generation. `SpiffeSSLContext` applies its own settings to every new context, but it has no ALPN selection callback and no `authorize_fn`. See [Credential Rotation](README.md#credential-rotation).
- **Documentation:** `SpiffeSSLContext` works only with clients that call `wrap_socket`, such as synchronous `httpx`. It doesn't support asyncio, which needs `wrap_bio`. The documentation presented it as an `ssl.SSLContext` for any HTTP library.

### Fixed

- Uploads through a `SpiffeSSLContext` failed with `OpenSSL.SSL.WantWriteError` when the send buffer filled on a socket with a timeout. This affected synchronous `httpx` with its default timeout, typically for bodies of 1 MiB or more. In 0.5.2, `httpx.Timeout(5.0, write=None)` avoids the error, without a limit on writes. Reads, `send` and the client handshake now wait as in the standard library, each within one timeout. Before, every wait of a read or a handshake got the full timeout, so a slow handshake that used to complete can now time out. Where a closed connection raised `OpenSSL.SSL.SysCallError` or `OpenSSL.SSL.ZeroReturnError`, an `OSError` that `httpx` translates is raised instead.
- A closed listener stayed subscribed to its `X509Source` and rebuilt its TLS context on every update until it was garbage collected. `close()` now ends the subscription.
- `listen()` could leave its socket open until garbage collection when it failed, for example with `OverflowError` for port 65536. It now closes the socket, and an error from closing it no longer replaces the original one.
- `listen()` and `SpiffeSSLContext()` could stay subscribed to the `X509Source` if `KeyboardInterrupt` arrived while they were subscribing. They now unsubscribe.
- Building from source now requires `setuptools>=77.0.1`. The declared `>=68` allowed versions that can't build the package.

## [0.5.2] - 2026-12-17

### Security

- Hardening: Servers built with `listen`, `SpiffeSSLContext` or `create_ssl_context` no longer resume TLS sessions, even if a session ID context is set on the context, so peer verification and `authorize_fn` apply to every handshake as configured. At the default settings, servers didn't resume sessions before either, because no session ID context is set. A client that offers a session now gets a full handshake. Before, with `cryptography` older than 51, the server aborted that handshake with `session id context uninitialized`. See [Session Resumption](README.md#session-resumption).

### Changed

- **Dependencies:** Raise the minimum `spiffe` version from 0.3.0 to 0.4.2 to include fixes for watcher reliability, client shutdown and interrupted source initialization, along with stricter SPIFFE ID parsing. Update any dependency pins or lockfiles that select an earlier version. See the [`spiffe` changelog](https://github.com/HewlettPackard/py-spiffe/blob/main/spiffe/CHANGELOG.md).

## [0.5.1] - 2026-12-16

### Deprecated

- `create_ssl_context()` now emits a `FutureWarning`. With pyOpenSSL 26.2 or later, a context that has created a connection keeps presenting its previous SVID after rotation. Migrate to `listen()`, `dial()` or `SpiffeSSLContext`. Users of `listen()` or `SpiffeSSLContext` on `spiffe-tls` 0.3.2 through 0.4.1 should upgrade to 0.5.x. See [Credential Rotation](README.md#credential-rotation).

### Fixed

- `create_ssl_context()` no longer keeps every context it returned alive until the `X509Source` closes. A context that is no longer referenced can be garbage collected, and its subscription is removed on the next source update.
- `dial()` no longer leaves its socket open until garbage collection when the connection or handshake fails, `authorize_fn` rejects the server, or the call is interrupted. It closes the socket and raises the same exception as before.

## [0.5.0] - 2026-12-11

### Security

- **TLS peer verification ([GHSA-3275-9hxr-wxrv](https://github.com/HewlettPackard/py-spiffe/security/advisories/GHSA-3275-9hxr-wxrv)):** `listen`, `dial`, `create_ssl_context` and `SpiffeSSLContext` now accept a peer certificate only if it meets the X509-SVID leaf profile and its chain validates against the `X509Source`'s current bundle for the peer's own trust domain, with or without `authorize_fn`. Before, a CA from any bundle, or a system root with the web PKI options, could authenticate any SPIFFE ID. Handshakes that verify a peer fail if the source is closed or has failed. The check doesn't run when peer verification is off (`ssl.CERT_NONE`), or for a client that presents no certificate to a server that doesn't require one.
- **Known limitation:** The owner of any bundle in the source can make valid peers of another trust domain fail, for example by publishing a cross-signed variant of their intermediate. This is a denial of service, not impersonation. See [Peer Authentication](README.md#peer-authentication).

### Breaking changes

- **Web PKI options:** `ClientTlsMode.TLS_WEB` now behaves like `TLS`, `ServerTlsMode.MTLS_WEB` like `MTLS` (it still requires a client X509-SVID), and `use_system_trusted_cas=True` no longer loads system roots. Web PKI servers and clients are rejected. Use a standard `ssl.SSLContext` for them.
- **Partial chains:** Peers that rely on `ssl.VERIFY_X509_PARTIAL_CHAIN` with an intermediate as the only trust anchor are rejected. Add the root CA to the peer's trust-domain bundle. If that root also signs other trust domains' intermediates, they can then issue SVIDs for this trust domain too.
- **Listener context:** The context returned by `listener.get_context()` is replaced on each source update, so settings applied to it, such as a minimum TLS version, options, ciphers or an ALPN callback, are lost after the next update.
- **`authorize_fn`:** Only a return value of `True` accepts a peer. Any other value, including a truthy one or a coroutine, rejects it. An exception rejects the peer and is logged instead of propagating.
- **`SpiffeSSLContext.set_ciphers`:** Suites without authentication or encryption (`aNULL`, `eNULL`) are always removed, so a server must present a certificate. A cipher string with a NUL character raises `ValueError`, and one made only of such suites raises `SSL.Error`.

### Deprecated

- `ClientTlsMode.TLS_WEB`, `ServerTlsMode.MTLS_WEB` and `use_system_trusted_cas=True` emit a `FutureWarning`.
- `create_ssl_context` emits a `DeprecationWarning`. Its context is still updated in place, so its intermediates accumulate across updates and an update can crash the process if other threads are creating connections from it. Use `listen`, `dial` or `SpiffeSSLContext`. `SpiffeSSLContext` takes no `authorize_fn`; a client that requires a particular SPIFFE ID should use `dial` with `authorize_fn`.

### Changed

- `SpiffeSSLContext.verify_flags` apply only to OpenSSL's check against all bundles. The check against the peer's trust-domain bundle uses default flags.
- The contexts the package builds disable TLS 1.2 renegotiation.
- `dial` no longer registers its connection's context for later source updates.
- Messages logged when a peer is rejected are cut to 512 characters, because they can contain text chosen by the peer.

### Fixed

- **Credential rotation:** `listen` and `SpiffeSSLContext` now build a new TLS context on each `X509Source` update instead of changing the one in use. Rotation no longer races with handshakes, the presented chain no longer grows, and removed authorities stop being trusted. If a rebuild fails, the previous context stays in use. Settings made through `SpiffeSSLContext` carry over to each new context.
- **SPIFFE ID scheme:** Peers with an upper- or mixed-case scheme, such as `SPIFFE://a.test/service`, are accepted. The built-in authorizers used to reject them.

## [0.4.1] - 2026-10-29

### Changed

- **Dependencies:** Allow `spiffe>=0.3.0,<0.5.0`, adding support for the `spiffe` `0.4.x` release line while retaining support for `0.3.x`.

## [0.4.0] - 2026-06-15

### Changed

- **Dependencies:** Require `spiffe>=0.3.0,<0.4.0` so `spiffe-tls` installs resolve against the corrected `spiffe` `0.3.x` release line.

## [0.3.2] - 2026-05-11

### Fixed

- **TLS peer authorization:** Parse SPIFFE URI subject alternative names safely during peer certificate authorization.

### Changed

- **Dependencies:** Require `spiffe>=0.2.9` so `spiffe-tls` installs stay aligned with the current core release line.


## [0.3.1] – 2026-03-15

### Development
- Enable pyright strict mode; minor typing and code cleanup in `spiffetls.util`.
- Move shared dev dependencies to workspace root; replace per-package Makefiles with shared runner.


## [0.3.0] – 2026-02-24

### Added
- Added `SpiffeSSLContext` for standard library `ssl.SSLContext` compatibility, enabling seamless integration with httpx, requests, urllib3, and other HTTP libraries (#364)

### Changed
- Added PEP 561 `py.typed` markers for downstream type checking (#372)
- Migrated build system from Poetry to uv
- Replaced black and flake8 with ruff for formatting and linting

### Development
- Enabled mypy strict mode in tests
- Added pyright type checking with `--verifytypes` validation
- Improved test reliability by letting OS pick listening ports

## [0.2.2] – 2026-01-17

### Changed
- Updated dependency on `spiffe` to v0.2.3.

### Dependencies
- Bumped pyOpenSSL to 25.3.0.


## [0.2.1] - 2025-06-11

### Changed
- Bumped `spiffe` dependency to `0.2.1`

## [0.2.0] - 2025-06-09

### Changed
- Dropped support for Python 3.9.
- Updated minimum required Python version to **3.10**.
- Bumped `cryptography` dependency from `^43.0` to `^44.0` in `spiffe` package.

### Notes
- `cryptography>=44.0` requires Python 3.10 or later.
- This release introduces a **breaking change** due to the updated Python compatibility and dependency requirements.
