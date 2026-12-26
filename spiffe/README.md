# `spiffe` package

Python client for the [SPIFFE](https://spiffe.io)
[Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md). It fetches a workload's
[X.509-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md),
[JWT-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) and trust bundles from an agent such as
[SPIRE](https://github.com/spiffe/spire), and validates JWT-SVIDs received from other workloads.

`X509Source` keeps the workload's X.509-SVID and the X.509 bundles current as they rotate. `JwtSource` does the same for
the JWT bundles and fetches a JWT-SVID each time you ask for one.

For TLS connections, use the experimental [`spiffe-tls`](https://pypi.org/project/spiffe-tls/) package, which builds on
this one. Both are part of [py-spiffe](https://github.com/HewlettPackard/py-spiffe).

## Installation

```bash
pip install spiffe
```

Requires Python 3.10 or later.

## Prerequisites

- A running instance of [SPIRE](https://github.com/spiffe/spire) or another SPIFFE Workload API implementation.
- The `SPIFFE_ENDPOINT_SOCKET` environment variable set to the address of the Workload API, for example
  `unix:///tmp/spire-agent/public/api.sock`, or the address passed as `socket_path`.

The address needs a scheme. Only `unix:` addresses (Unix domain sockets) are supported; a plain path, `tcp:` or
`npipe:` address is rejected.

## Usage

### X509Source

```python
from spiffe import X509Source

with X509Source(timeout_in_seconds=30) as source:
    x509_svid = source.get_x509_context().default_svid
    print(f'SPIFFE ID: {x509_svid.spiffe_id}')
```

Creating a source blocks until the first update arrives from the Workload API. If none arrives, the result depends on
the cause:

- The socket file doesn't exist: the constructor raises `ArgumentError` at once, with or without `timeout_in_seconds`.
  It doesn't wait for the agent to create the file. `WorkloadApiClient` does the same.
- The agent doesn't answer, nothing listens on the socket, or the workload isn't registered: the source keeps trying.
  With `timeout_in_seconds`, the constructor raises `X509SourceError` when the time runs out. Without it, the
  constructor waits indefinitely.

The `X509SourceError` doesn't tell those causes apart. `WorkloadApiClient.fetch_x509_svid(timeout=5.0)` does:
its `FetchX509SvidError` includes the gRPC status, for example `PERMISSION_DENIED` for a workload that isn't registered.
`JwtSource` starts the same way and raises `JwtSourceError`.

While the agent is unreachable or denies the workload, a source keeps what it last received, and the
`spiffe.workloadapi.workload_api_client` logger reports the outage: a `WARNING` for each cause, then an `INFO` when
updates resume or an `ERROR` if they have stopped for good. After that `ERROR`, the source is closed, and you need to
create a new one.

When the workload receives more than one X.509-SVID, pass an `svid_picker` to choose the one that the source, and
`spiffe-tls`, use, for example by its `hint`. The source calls it with all SVIDs on every Workload API update, not only
at startup.

If the picker raises, the source closes permanently, and a later update doesn't reopen it. The
`spiffe.workloadapi.x509_source` logger reports it as an `ERROR`; the client's logger does so only for an exception
outside `Exception`, such as `SystemExit`. Renaming or removing the expected hint at runtime therefore takes the source,
and any TLS context built on it, out of service until the process creates a new source. Raise a descriptive error when
no SVID matches:

```python
from spiffe import X509Source


def pick_internal(svids):
    for svid in svids:
        if svid.hint == 'internal':
            return svid
    raise ValueError("no X.509-SVID with hint 'internal'")


with X509Source(timeout_in_seconds=30, svid_picker=pick_internal) as source:
    x509_svid = source.get_x509_context().default_svid
    print(f'SPIFFE ID: {x509_svid.spiffe_id}, hint: {x509_svid.hint}')
```

### JwtSource

Each `fetch_svid` call requests a new JWT-SVID from the agent. Send its `token` to the service named in the audience:

```python
from spiffe import JwtSource

with JwtSource(timeout_in_seconds=30) as source:
    jwt_svid = source.fetch_svid(audience={'https://api.example.org'}, timeout=5.0)
    print(f'SPIFFE ID: {jwt_svid.spiffe_id}')
    print(f'Expires at (Unix time): {jwt_svid.expiry}')
```

#### Validate a token you receive

Validation shows which SPIFFE ID a token was issued to, not that this ID may call you, so check both:

```python
from getpass import getpass

from spiffe import JwtSource, JwtSvid, SpiffeId
from spiffe.errors import PySpiffeError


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


allowed = SpiffeId('spiffe://example.org/frontend')

# Open one source when the service starts, and close it when the service stops.
with JwtSource(timeout_in_seconds=30) as source:
    # In a service, the bearer token of each request. Don't print or log it.
    token = getpass('JWT-SVID: ')
    try:
        authorize_caller(token, 'https://api.example.org', allowed, source)
        print('Accepted')
    except PermissionError as err:
        print(f'Rejected: {err}')
```

`authorize_caller` raises `PermissionError` for a rejected token. Any other exception, such as the `JwtSourceError` of a
closed source, means that the service can't validate tokens, so answer with a server error. `spiffe` 0.4.2 and earlier
can also raise others, such as `KeyError`, for some malformed tokens.

To accept several SPIFFE IDs, call it for each one and reject the token only if every call does. They can be in
different trust domains, because each call uses the bundle of its own ID. The source also holds the bundles of the trust
domains your workload is federated with, so their IDs need no other code.

Accept tokens only over TLS: whoever holds one can use it until it expires.

The bundles are in memory, so validating a token doesn't call the agent. While the agent is unreachable, the source
keeps the last bundles: it rejects tokens signed with a newer key, and still trusts a key removed since.

`WorkloadApiClient.validate_jwt_svid` asks the agent to validate the token instead. Use it if you validate tokens too
rarely to keep a source open. It calls the agent for each token, and raises `ValidateJwtSvidError` both for a bad token
and for an unreachable agent. Authorize the SPIFFE ID it returns in the same way.

`JwtSvid.parse_insecure` doesn't check the signature, so don't use it to accept a caller.

### Preforking servers and `multiprocessing`

A source inherited after a fork stops receiving updates, because its background thread runs only in the parent. Its
methods, including `is_closed()` and `close()`, can block indefinitely. Create a new source in each worker.

By default, Gunicorn loads the application in each worker, so the application can create the source when it's imported.
With `--preload`, Gunicorn loads the application before it forks. Create the source in a
[`post_fork`](https://gunicorn.org/reference/settings/#post_fork) hook instead:

```python
# gunicorn.conf.py, for an application in myapp.py that sets source = None and uses myapp.source
import myapp
from spiffe import X509Source


def post_fork(server, worker):
    myapp.source = X509Source(timeout_in_seconds=30)


def worker_exit(server, worker):
    if myapp.source is not None:
        myapp.source.close()
```

uWSGI loads the application before it forks. Either set `lazy-apps` and create the source when the application is
imported, or leave it unset and create the source in a function decorated with
[`@postfork`](https://uwsgi-docs.readthedocs.io/en/latest/PythonDecorators.html) from `uwsgidecorators`. Before uWSGI
2.0.27, also set `enable-threads`. Without it, the source may not update.

With `multiprocessing`, create the source in the function that the new process runs, or in the `initializer` of a
`Pool`, whatever the
[start method](https://docs.python.org/3/library/multiprocessing.html#contexts-and-start-methods). With `fork`, the new
process inherits all sources of its parent. With `forkserver`, it can inherit a source that the main script creates
outside its `if __name__ == '__main__':` block.

Create each `WorkloadApiClient` after the fork too. One that made a call before it can block in the same way, because of
[how gRPC handles forks](https://github.com/grpc/grpc/blob/master/doc/fork_support.md).

### WorkloadApiClient

`WorkloadApiClient` calls the Workload API directly and keeps nothing current:

```python
from spiffe import WorkloadApiClient

with WorkloadApiClient(default_timeout=5.0) as client:
    x509_svid = client.fetch_x509_svid()
    print(f'SPIFFE ID: {x509_svid.spiffe_id}')

    jwt_svid = client.fetch_jwt_svid(audience={'https://api.example.org'}, timeout=1.0)
    print(f'SPIFFE ID: {jwt_svid.spiffe_id}')
```

`default_timeout` is the deadline in seconds for each blocking call, and a call's own `timeout` overrides it. Without
either, a call waits indefinitely if the Workload API doesn't answer. When the deadline passes, the call raises its own
error, such as `FetchJwtSvidError`. The streaming methods have no deadline.

When a workload has more than one identity, the Workload API may attach an operator-defined `hint`, such as `internal`
or `external`, to each SVID. `X509Svid` and `JwtSvid` expose it, as an empty string when it isn't set:

```python
from spiffe import WorkloadApiClient

with WorkloadApiClient(default_timeout=5.0) as client:
    svids = client.fetch_x509_svids()
    external = next((s for s in svids if s.hint == 'external'), None)
```

Your code has to handle a missing or unexpected hint. The hint isn't part of the certificate or token, isn't
authenticated and is never sent to peers, so don't use it to authorize a peer. A `JwtSvid` returned by
`JwtSvid.parse_and_validate` or `WorkloadApiClient.validate_jwt_svid` always has an empty one.

If several SVIDs in a response have the same hint, the client keeps only the first, as the Workload API specification
recommends. The trust bundles of the skipped X.509-SVIDs are still added to the X.509 context. SVIDs without a hint are
never dropped.

## Testing

[Testing without SPIRE](https://github.com/HewlettPackard/py-spiffe/blob/main/docs/testing-without-spire.md) shows how
to test your integration with `pytest` alone.

## Contributing

See the [contribution guidelines](https://github.com/HewlettPackard/py-spiffe/blob/main/CONTRIBUTING.md), and report
problems in the [issue tracker](https://github.com/HewlettPackard/py-spiffe/issues). The
[CHANGELOG](https://github.com/HewlettPackard/py-spiffe/blob/main/spiffe/CHANGELOG.md) lists the changes in each release.
