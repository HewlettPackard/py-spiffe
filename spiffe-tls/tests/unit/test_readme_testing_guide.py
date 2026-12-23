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

# Runs the Python blocks of docs/testing-without-spire.md as a reader would: as one test file.

import subprocess
import sys
from pathlib import Path

from testutils.readme import python_blocks

ROOT = Path(__file__).parents[3]


def test_guide(tmp_path: Path) -> None:
    source = ''
    for block in python_blocks(ROOT / 'docs' / 'testing-without-spire.md').values():
        # The empty lines give failures the line numbers of the page.
        source += '\n' * (block.line - 1 - source.count('\n')) + block.code
    (tmp_path / 'test_identity.py').write_text(source, encoding='utf-8')

    result = subprocess.run(
        [sys.executable, '-m', 'pytest', 'test_identity.py'],
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout


def test_guide_uses_the_readme_function() -> None:
    guide = python_blocks(ROOT / 'docs' / 'testing-without-spire.md')['JWT-SVID validation']
    readme = python_blocks(ROOT / 'spiffe' / 'README.md')['Validate a token you receive']
    function = guide.code[guide.code.index('def authorize_caller') :]
    assert function in readme.code
