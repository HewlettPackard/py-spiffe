# Changelog

## [0.4.3] - 2027-01-05

### Security
- **X.509:** Fix very slow parsing of DER certificates that contain a
  very long object identifier. A 100 KB certificate could take over 10
  seconds, and now takes milliseconds. This concerns certificates from
  the Workload API and those you pass to `X509Svid` or `X509Bundle`, not
  the certificates of TLS peers in `spiffe-tls`. The cause is
  [CVE-2026-59885](https://github.com/pyasn1/pyasn1/security/advisories/GHSA-8ppf-4f7h-5ppj)
  in `pyasn1` before 0.6.4, which all earlier `spiffe` releases allow.
  You're affected if your environment or lock file has such a version.
  With an earlier `spiffe`, upgrade `pyasn1` to 0.6.5, which `spiffe`
  now requires. It also fixes a milder case of slow certificate parsing.
- **JWT-SVID:** Hardening: `JwtSvid.parse_and_validate` and
  `JwtSvid.parse_insecure` now raise `InvalidTokenError` for these
  tokens, which some PyJWT versions accept:
  - characters outside base64url, such as `=` padding, or more than
    three segments
  - a `crit` header that isn't a non-empty array, or that names an
    extension that is unsupported or missing from the header (PyJWT
    before 2.12.0)
  - in `parse_and_validate` only, an `ES256`, `ES384` or `ES512` token
    whose key is on another curve (PyJWT before 2.11.0)

  `parse_and_validate` already required a valid signature by a key in
  the bundle. Fetching or validating a token of the first two kinds
  through `WorkloadApiClient` raises `FetchJwtSvidError` or
  `ValidateJwtSvidError`.
- **JWT bundles:** `JwtBundle.parse` now skips keys that are unusable
  because of their type, curve or members, and logs a `WARNING` with
  their number. Previously, one such key could close `JwtSource` for all
  trust domains, depending on the PyJWT version and the other keys in
  the bundle. If all keys are skipped, the bundle has no authorities and
  validation raises `AuthorityNotFoundError`. A usable key without a
  `kid`, or a key that the local OpenSSL doesn't support, still rejects
  the whole bundle, which closes `JwtSource`.

### Changed
- **Workload API:** The `spiffe.workloadapi.workload_api_client` logger
  now reports when the update stream is lost, for example because the
  agent is unreachable or denies the workload: one `WARNING` for each
  cause in an outage, not repeated while it lasts, and `INFO` on
  recovery. Repeats are logged at `DEBUG`. If an error ends the updates
  for good, it logs an `ERROR`, in addition to the source's own. Only
  the source logs an `Exception` from an `svid_picker`.
- **Documentation:** Correct or add these points about `X509Source` and
  `JwtSource`, whose behavior hasn't changed:
  - A source created before a process forks never updates in the child
    and doesn't report it.
    [Create it in each process](https://github.com/HewlettPackard/py-spiffe/blob/main/spiffe/README.md#preforking-servers-and-multiprocessing).
  - The `X509Source` accessors, including `get_x509_context`, return the
    source's own `X509Bundle` objects, not copies. Don't mutate them:
    `add_authority` and `remove_authority` change the trust anchors that
    the source returns until the next Workload API update. `spiffe`
    0.5.0 will return copies or immutable views.
  - If the Workload API socket file doesn't exist, the constructors
    raise `ArgumentError` at once, even with a timeout.
- **Documentation:** Show how to
  [validate a JWT-SVID and authorize its SPIFFE ID](https://github.com/HewlettPackard/py-spiffe/blob/main/spiffe/README.md#validate-a-token-you-receive).
  Catch `PySpiffeError` around `JwtSvid.parse_and_validate` to reject
  every bad token: `AuthorityNotFoundError` (unknown `kid`) and
  `ArgumentError` (empty token) aren't `JwtSvidError`s.
- **Documentation:** Add a guide to
  [testing without SPIRE](https://github.com/HewlettPackard/py-spiffe/blob/main/docs/testing-without-spire.md).

### Fixed
- **Workload API:** `X509Source` and `JwtSource` now close if an
  `svid_picker`, a subscriber or the processing of an update raises an
  exception outside `Exception`, such as `SystemExit` or
  `asyncio.CancelledError`. Previously, they stopped updating but stayed
  open with their last bundles and logged nothing, so `spiffe-tls` could
  keep accepting peers from a trust domain removed since. The streams of
  `WorkloadApiClient` now report such exceptions to `on_error`.
- **Workload API:** If such an exception comes before the first update,
  or a thread can't start, the constructors of `X509Source` and
  `JwtSource` now raise `X509SourceError` or `JwtSourceError` at once.
  Previously, they waited for their timeout, or forever without one, or
  raised `RuntimeError`.
- **Parsers:** For some malformed input, the `JwtSvid`, `JwtBundle` and
  `X509Svid` parsers raised `KeyError`, `TypeError` or other exceptions
  that `except PySpiffeError` misses. They now raise their documented
  errors: for example, `JwtSvid.parse_and_validate` raises
  `InvalidTokenError` when `exp` is missing, `null` or an array.
- **JWT bundles:** `JwtBundle.parse` now treats `keys` the same with
  every supported PyJWT version:
  - An empty array or `null` gives a bundle without authorities. PyJWT
    2.2.0 through 2.4.0 rejected it, which closed `JwtSource` or made
    its constructor fail.
  - A missing `keys`, or a value of `{}`, `""`, `0` or `false`, raises
    `ParseJWTBundleError`. PyJWT 2.5.0 and later treated these as empty.
    An entry that isn't an object also raises it; PyJWT 2.15.0 and later
    skipped it. Such an update closes `JwtSource` for all trust domains.
- **Workload API:** `X509Source` and `JwtSource` could store an update
  and call subscribers after they had closed. They now discard later
  updates, and a later error no longer changes what the getters report.
  `close()` doesn't wait for an update already being applied, which may
  still run its `svid_picker` or finish calling subscribers.
- **Workload API:** An update to `X509Source` or `JwtSource` could
  deadlock, and block later reads and `close()`, if a finalizer
  (`__del__` or a `weakref` callback) of the replaced SVID or bundles
  read the source.
- **Workload API:** An `Exception` from an application's log filter or
  handler no longer stops source updates or propagates from `close()`.
  Other exceptions, such as `SystemExit`, still do both.
- **JWT bundles:** `import spiffe` no longer emits a
  `CryptographyDeprecationWarning` for DSA with `cryptography` 51.
- **Build:** Building from source now requires `setuptools>=77.0.1`. The
  declared `>=68` allowed versions that can't build the package.

### Deprecated
- **Workload API:** Calling `fetch_svid` or `fetch_svids` on a closed
  `JwtSource` that uses a caller-supplied `WorkloadApiClient` emits a
  `FutureWarning`. It still reaches the Workload API, but will raise in
  the next breaking release, as it already does once a source has closed
  a client of its own. A source also closes itself after an error that
  ends its updates.
  Migration: fetch while the source is open, or call
  `WorkloadApiClient.fetch_jwt_svid` or `fetch_jwt_svids` directly.

## [0.4.2] - 2026-12-16

### Fixed
- **Workload API:** Calling a closed `WorkloadApiClient` could crash
  the Python process with a segmentation fault. This could also happen
  when creating an `X509Source` or `JwtSource` with a closed client or
  an immediately expiring timeout, or when fetching a JWT-SVID after
  closing a `JwtSource` that owned its client. These operations now
  report errors through their existing error-handling mechanisms.

  `spiffe-tls` users get this fix by upgrading `spiffe`.
- **Workload API:** Interrupting `X509Source` or `JwtSource`
  initialization with `KeyboardInterrupt` or `SystemExit` no longer
  leaves a watcher running or a Workload API connection open.
  Caller-supplied clients remain open.

## [0.4.1] - 2026-12-15

### Security
- **SPIFFE ID:** Hardening: `SpiffeId` and `TrustDomain` now reject
  non-ASCII characters in the scheme and trust domain before lowercasing
  them.
  Since 0.2.7, a trust domain containing U+212A KELVIN SIGN was accepted
  and lowercased to ASCII `k`, so it parsed as a different, ASCII-only
  trust domain. No other character was affected. This covers SPIFFE IDs
  read from X.509-SVID URI SANs, JWT-SVID `sub` claims and `spiffe-tls`
  peer certificates. ASCII case handling is unchanged.

  `spiffe-tls` users also need to upgrade `spiffe` to get this change.

### Fixed
- **SPIFFE ID:** `SpiffeId` now hashes like the string it compares
  equal to, so set and dict lookups find a `SpiffeId` by its string
  form and the reverse. Previously `==` returned `True` but these
  lookups missed, and a set or dict could hold a `SpiffeId` and its
  equal string as two entries.
- **Workload API:** X.509 and JWT watchers no longer stop silently
  after approximately 1,000 consecutive retryable failures (85 minutes
  with the default backoff), which could leave `X509Source` and
  `JwtSource` serving stale material indefinitely. Watchers now
  continue retrying at the maximum backoff and report failures while
  computing or waiting for a retry through `on_error`.

  `spiffe-tls` users also need to upgrade `spiffe` to get this fix.

### Changed
- **Dependencies:** The `grpcio` minimum is now 1.84.1 (was 1.78.0), and `pem` releases up to 26 are now allowed (was `<24`).

## [0.4.0] - 2026-10-29

### Added
- **SVIDs:** Added `X509Svid.hint` and `JwtSvid.hint`, populated from the Workload API, to help select among multiple identities (e.g. in an `X509Source` `svid_picker`). Hints are empty when unset. As part of this support, Workload API responses now retain only the first SVID for each non-empty hint; previously, all were returned. Trust bundles from skipped X.509-SVIDs are still included in the X.509 context. ([#452](https://github.com/HewlettPackard/py-spiffe/issues/452))

### Fixed
- **SPIFFE ID:** Reject trailing newlines in trust domains and path segments when parsing `SpiffeId` and `TrustDomain`. Previously, validation could accept and retain a trailing newline because of regular-expression end-anchor behavior.

## [0.3.2] - 2026-10-01

### Fixed
- **JWT-SVID:** `JwtSvid.parse_and_validate()` now rejects a token whose `sub` claims a SPIFFE ID from a trust domain different from the supplied `JwtBundle`'s trust domain. Previously, a token signed by a key present in the bundle (e.g. a key/`kid` reused across trust domains) could validate even though its subject belonged to another trust domain. Callers validating federated tokens should select the matching bundle (for example via `JwtBundleSet.get_bundle_for_trust_domain`) before calling `parse_and_validate`.
- **Workload API:** X.509 and JWT watchers now reconnect when an active response stream ends normally, preserve retry state until a valid update is delivered, and treat explicit cancellation as a silent terminal condition.

### Changed
- **Dependencies:** Relaxed the `pyjwt` requirement from `>=2,<2.14` to `>=2,<3`, so downstream projects can adopt new `pyjwt` 2.x minor releases without waiting for a `spiffe` release.

## [0.3.1] - 2026-08-08

### Fixed
- **X.509:** Define `PRIVATE_KEY_TYPES` by aliasing cryptography's canonical `PrivateKeyTypes` instead of hand-maintaining a copy of the union. The previous copy referenced `dh.DHPrivateKey`, which [cryptography 50.0.0 deprecated](https://cryptography.io/en/latest/changelog/#v50-0-0) (FFDH), so touching it emits a `CryptographyDeprecationWarning` at import time; because that warning subclasses `UserWarning`, strict `filterwarnings = error` policies turned importing `spiffe` into an error. The alias also keeps the type in sync with cryptography (e.g. the newer ML-DSA/ML-KEM key types).

### Changed
- **JWT-SVID:** `JwtSvid.parse_and_validate()` no longer verifies the optional `iat` claim, preventing valid SVIDs from being rejected when issuer and validator clocks differ. Signature, audience, subject, and expiration validation are unchanged.

## [0.3.0] - 2026-06-15

### Breaking
- This release contains changes originally published as `0.2.10`. Because those changes are not patch-compatible, `0.2.10` has been yanked and the changes are republished as `0.3.0`.

### Added
- **Workload API:** Added `default_timeout` to `WorkloadApiClient` and per-call `timeout` arguments to blocking fetch and JWT validation methods. Per-call timeouts override the client default; `None` preserves the previous unbounded behavior. Streaming methods are unchanged.
- **JwtSource:** Added per-call `timeout` to `fetch_svid` and `fetch_svids`, passed through to the underlying `WorkloadApiClient`.

## [0.2.10] - 2026-06-07 [YANKED]

### Yanked
- Yanked because it included changes that were not patch-compatible. Use `0.3.0` instead.

## [0.2.9] - 2026-05-11

### Fixed

- **Workload API:** Cancel server-stream RPC iterators after one-shot `Fetch*` calls, so gRPC streaming RPCs are not left open.
- **Workload API sources:** Close the source after `JwtSource` or `X509Source` initialization failures and fatal stream errors. This cancels the stream and closes an owned `WorkloadApiClient`, preventing connection and background-task leaks.
- **X.509:** Write private key material with restrictive POSIX file permissions (`0o600`) at file creation time, including when overwriting an existing key file.


## [0.2.8] – 2026-05-08

### Changed
- Removed the upper bound on the `cryptography` dependency while keeping the `>=46` floor, allowing compatible future `cryptography` releases to resolve without requiring a package update.

## [0.2.7] – 2026-04-18

### Fixed
- Raised the minimum `grpcio` requirement to match the version implied by the checked-in `workload_pb2_grpc.py` generated code, so dependency pins cannot resolve to a runtime that fails on import.

### Changed
- Tightened `X509Svid` leaf SPIFFE ID validation to reject trust-domain root IDs in leaf certificates (a non-empty path is required).
- In `X509Svid.parse()`, `X509Svid.parse_raw()`, and `X509Svid.load()`, leaf certificate SPIFFE ID validation now occurs before private key parsing; when both the leaf SPIFFE ID and private key are invalid, `InvalidLeafCertificateError` now takes precedence over `ParsePrivateKeyError`.
- Accept mixed-case SPIFFE URI scheme and trust domain input during `SpiffeId`/`TrustDomain` parsing, while canonicalizing trust domains to lowercase output.
- Allow underscore (`_`) in trust-domain labels (for example `trust_domain_1.example.org`) to align trust-domain validation with SPIFFE ID spec section 2.1.
- Relax trust-domain validation to follow SPIFFE trust-domain character-set rules (`[a-z0-9._-]`), including non-DNS-shaped names such as `example..org`, `.example.org`, `example.org.`, `-example.org`, and `example-.org`.

## [0.2.6] – 2026-03-15

### Fixed
- Handle single-string `aud` claim in `JwtSvid` constructor per RFC 7519 §4.1.3 when there is only one audience (Fixes #404).
- Add atomic X.509 context snapshot getter in workload API for consistent reads during updates. (Fixes #399)

### Deprecated
- `X509Source.svid` and `X509Source.bundles` are deprecated; use the new snapshot getter API instead.

### Development
- Move shared dev dependencies to workspace root; replace per-package Makefiles with shared runner.


## [0.2.5] – 2026-03-07

### Fixed
- Raised protobuf runtime requirement to `>=6.31.1,<8` to prevent gencode/runtime mismatches with checked-in generated protobuf code (e.g. gencode 6.31.1 with runtime 5.x).


## [0.2.4] – 2026-02-24

### Fixed
- Hardened JWT and X.509 SVID validation and error handling (#375)

### Changed
- Refactored workload API source lifecycle and client behavior for improved robustness (#376)
- Privatized `proto` module internals for cleaner public API surface
- Added PEP 561 `py.typed` markers for downstream type checking (#372)
- Migrated build system from Poetry to uv
- Replaced black and flake8 with ruff for formatting and linting
- Updated dependencies:
  - cryptography to 46.0.4
  - grpcio to 1.78.0
  - protobuf to 6.33.5
  - pyjwt[crypto] to permit 2.11.x

### Development
- Enabled mypy strict mode across src and tests
- Added pyright type checking with `--verifytypes` validation
- Updated codegen for protobuf compilation

## [0.2.3] – 2026-01-17

### Fixed
- Fixed initialization timeout handling in `JwtSource` and `X509Source`, ensuring timeouts raise the correct error and watcher threads do not block process shutdown (#369)

### Changed
- Updated dependencies:
  - grpcio to 1.76.0
  - cryptography to 46.0.3
  - protobuf to 6.33.x
  - pyasn1 to 0.6.2

### Development
- Updated tooling:
  - pytest to 9.0.2
  - mypy to 1.19.1
  - mypy-protobuf to 5.0.0
  - black to 25.12.0
  - pre-commit to 4.3.0

## [0.2.2] - 2025-07-15

## Changed
- Fix #324: issue with single string audience (#325)
- Bump grpcio to 1.73.1 (#322)
- Bump cryptography to 45.0.5 (#323)

## [0.2.1] - 2025-06-11

### Changed
- Bumped `cryptography` dependency to `^45.0`.

## [0.2.0] - 2025-06-09

### Changed
- Dropped support for Python 3.9.
- Updated minimum required Python version to **3.10**.
- Bumped `cryptography` dependency from `^43.0` to `^44.0`.

### Notes
- `cryptography>=44.0` requires Python 3.10 or later.
- This release introduces a **breaking change** due to the updated Python compatibility and dependency requirements.
