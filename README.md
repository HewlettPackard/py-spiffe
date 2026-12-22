# py-spiffe

[![CI](https://github.com/HewlettPackard/py-spiffe/actions/workflows/build.yaml/badge.svg?branch=main)](https://github.com/HewlettPackard/py-spiffe/actions/workflows/build.yaml?branch=main)

Python packages for [SPIFFE](https://spiffe.io) workload identity: a
[Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) client,
[X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) and
[JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) handling, and experimental mutual TLS
(mTLS) support.

| Package | What it does | |
| --- | --- | --- |
| [`spiffe`](spiffe/README.md) | Fetches X.509-SVIDs, JWT-SVIDs and trust bundles from the Workload API, follows X.509-SVID and bundle rotation, and validates JWT-SVIDs | [![PyPI spiffe](https://badge.fury.io/py/spiffe.svg)](https://pypi.org/project/spiffe/) |
| [`spiffe-tls`](spiffe-tls/README.md) (experimental) | TLS and mTLS with SPIFFE identities, built on [pyOpenSSL](https://pypi.org/project/pyOpenSSL/) | [![PyPI spiffe-tls](https://badge.fury.io/py/spiffe-tls.svg)](https://pypi.org/project/spiffe-tls/) |

## Installation

You can install the `spiffe` and `spiffe-tls` packages directly from PyPI:

```bash
pip install spiffe
pip install spiffe-tls
```

## Examples

Manual smoke test examples are documented in [examples/README.md](examples/README.md).
They are exposed as `uv` entry points:

- `uv run --package py-spiffe-examples mtls-smoke-server`
- `uv run --package py-spiffe-examples mtls-smoke-client`
- `uv run --package py-spiffe-examples httpx-stdlib-mtls-client`

These examples are intended for manual testing only and not for production use.

## Contributing

Contributions to both `spiffe` and the `spiffe-tls` packages are welcome! Please see
our [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute to the project.
