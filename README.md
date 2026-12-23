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

```bash
pip install spiffe
pip install spiffe-tls  # also installs spiffe
```

Both packages require Python 3.10 or later. CI tests them with Python 3.10 to 3.13 on Linux x86_64. They connect to the
Workload API only through `unix:` addresses (Unix domain sockets).

## Testing

[Testing without SPIRE](docs/testing-without-spire.md) shows how to test your integration with `pytest` alone.

## Examples

[examples/README.md](examples/README.md) describes programs for manual smoke tests against a running SPIRE agent. They
aren't meant for production use.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to set up the project, test a change and open a pull request. Report bugs in the
[issue tracker](https://github.com/HewlettPackard/py-spiffe/issues), and vulnerabilities privately, as the
[security policy](SECURITY.md) describes.
