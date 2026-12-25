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

# Runs every Python block of the package README as shown, against a Workload API server in this
# process.

import io
import sys
from collections.abc import Callable
from contextlib import redirect_stdout
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

from spiffe._proto import workload_pb2
from testutils.certs import BUNDLE, CHAIN1, CHAIN2, KEY1, KEY2
from testutils.jwt import TEST_EXPIRY, generate_test_jwt_token
from testutils.readme import Block, check_block, python_blocks
from testutils.workload_api import WORKLOAD_ID, workload_api

EXTERNAL_ID = 'spiffe://example.org/service'
INTERNAL_ID = 'spiffe://example.org/service2'
AUDIENCE = 'https://api.example.org'

# The internal SVID comes second, so that it isn't the default one.
X509_SVIDS = workload_pb2.X509SVIDResponse(
    svids=[
        workload_pb2.X509SVID(
            spiffe_id=spiffe_id,
            x509_svid=chain,
            x509_svid_key=key,
            bundle=BUNDLE,
            hint=hint,
        )
        for spiffe_id, chain, key, hint in (
            (EXTERNAL_ID, CHAIN1, KEY1, 'external'),
            (INTERNAL_ID, CHAIN2, KEY2, 'internal'),
        )
    ]
)


def printed(block: Block) -> str:
    """Runs the block and returns its output. If it opens a source, it has to close it."""
    with redirect_stdout(io.StringIO()) as output:
        names = block.run()
    assert 'source' not in names or names['source'].is_closed()
    return output.getvalue()


def check_x509_source(block: Block) -> None:
    assert printed(block) == f'SPIFFE ID: {EXTERNAL_ID}\n'


def check_svid_picker(block: Block) -> None:
    assert printed(block) == f'SPIFFE ID: {INTERNAL_ID}, hint: internal\n'


def check_jwt_source(block: Block) -> None:
    assert printed(block) == (
        f'SPIFFE ID: {WORKLOAD_ID}\nExpires at (Unix time): {TEST_EXPIRY}\n'
    )


def check_validate_token(block: Block) -> None:
    other_id = 'spiffe://example.org/other'
    for spiffe_id, output in (
        ('spiffe://example.org/frontend', 'Accepted\n'),
        (other_id, f'Rejected: {other_id} is not allowed\n'),
    ):
        token = generate_test_jwt_token(spiffe_id=spiffe_id, audience={AUDIENCE})
        with patch('getpass.getpass', return_value=token):
            assert printed(block) == output


def check_gunicorn_config(block: Block) -> None:
    myapp = ModuleType('myapp')
    setattr(myapp, 'source', None)
    with patch.dict(sys.modules, myapp=myapp):
        hooks = block.run()
    # Gunicorn also calls worker_exit when post_fork raised.
    hooks['worker_exit'](None, None)

    hooks['post_fork'](None, None)
    source = getattr(myapp, 'source')
    assert str(source.get_x509_context().default_svid.spiffe_id) == EXTERNAL_ID
    hooks['worker_exit'](None, None)
    assert source.is_closed()


def check_client(block: Block) -> None:
    assert printed(block) == f'SPIFFE ID: {EXTERNAL_ID}\nSPIFFE ID: {WORKLOAD_ID}\n'


def check_hint(block: Block) -> None:
    # The external SVID comes second here, so that only its hint can select it.
    with workload_api(workload_pb2.X509SVIDResponse(svids=reversed(X509_SVIDS.svids))):
        external = block.run()['external']
    assert str(external.spiffe_id) == EXTERNAL_ID
    assert external.hint == 'external'


CHECKS: dict[str, Callable[[Block], None]] = {
    'X509Source': check_x509_source,
    'X509Source (2)': check_svid_picker,
    'JwtSource': check_jwt_source,
    'Validate a token you receive': check_validate_token,
    'Preforking servers and `multiprocessing`': check_gunicorn_config,
    'WorkloadApiClient': check_client,
    'WorkloadApiClient (2)': check_hint,
}
BLOCKS = python_blocks(Path(__file__).parents[2] / 'README.md')


@pytest.mark.parametrize('name', sorted(BLOCKS.keys() | CHECKS.keys()))
def test_readme_block(name: str) -> None:
    with workload_api(X509_SVIDS):
        check_block(name, BLOCKS, CHECKS)
