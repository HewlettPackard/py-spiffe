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

import json
import sys
from pathlib import Path
from typing import Any, List

import pytest
from pytest_mock import MockerFixture

TESTS_DIR = Path(__file__).parent
sys.path.append(str(TESTS_DIR))


@pytest.fixture
def too_deep_json(mocker: MockerFixture) -> List[object]:
    """Makes json.loads raise RecursionError for a document that contains 'too-deep'.

    The depth at which it raises one by itself depends on the interpreter and its stack, so tests
    inject the error. Returns the documents that it raised for.
    """
    loads = json.loads
    raised: List[object] = []

    def loads_or_raise(document: Any, *args: Any, **kwargs: Any) -> Any:
        if 'too-deep' in str(document):
            raised.append(document)
            raise RecursionError('injected')
        return loads(document, *args, **kwargs)

    mocker.patch('json.loads', loads_or_raise)
    return raised
