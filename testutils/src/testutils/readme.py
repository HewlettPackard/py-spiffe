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

"""Finds the Python blocks of a package README and runs them as shown."""

import os
import re
import textwrap
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from importlib.metadata import distribution
from pathlib import Path
from typing import Any

import pytest
from packaging.version import Version

from testutils.utils import run_with_time_limit

# A heading, or a fenced block with its language and content.
_HEADING_OR_BLOCK = re.compile(
    r'^\#+\ +(?P<heading>[^\n]+)$'
    r'|^\ *(?P<fence>```+|~~~+)\ *(?P<language>\w*)[^\n]*\n(?P<code>.*?)(?:^\ *(?P=fence)|\Z)',
    re.MULTILINE | re.DOTALL | re.VERBOSE,
)
_VERSION_NOTE = re.compile(r'^# Needs (\S+) (\S+) or later$', re.MULTILINE)


@dataclass(frozen=True)
class Block:
    readme: Path
    line: int
    code: str

    def run(self, names: dict[str, Any] | None = None) -> dict[str, Any]:
        """Runs the block as a program and returns its names, or raises what it raises.

        Raises TimeoutError if it doesn't end in time.
        """
        names = {} if names is None else names
        names['__name__'] = '__main__'
        # The empty lines give tracebacks the line numbers of the README.
        source = '\n' * (self.line - 1) + self.code
        code = compile(source, str(self.readme), 'exec')
        run_with_time_limit(lambda: exec(code, names), seconds=20)
        return names


def python_blocks(readme: Path) -> dict[str, Block]:
    """Returns the blocks by heading. The second one under the same heading is 'Heading (2)'.

    Every block that isn't tagged as bash counts, so a missing or misspelled tag hides none.
    """
    text = readme.read_text(encoding='utf-8')
    blocks: dict[str, Block] = {}
    heading = ''
    for match in _HEADING_OR_BLOCK.finditer(text):
        if match['heading']:
            heading = match['heading']
        elif match['language'] != 'bash':
            name, count = heading, 1
            while name in blocks:
                count += 1
                name = f'{heading} ({count})'
            line = text.count('\n', 0, match.start('code')) + 1
            blocks[name] = Block(readme, line, textwrap.dedent(match['code']))
    return blocks


def check_block(
    name: str, blocks: dict[str, Block], checks: dict[str, Callable[[Block], None]]
) -> None:
    """Runs the check of a block, and fails if the block or its check is missing.

    `./dev test-published` sets README_TESTS_PUBLISHED. Only then, a block whose note names a
    newer version than the installed one is skipped, after checking that it really fails. The
    packages in this repository keep the last released version until the next release.
    """
    assert name in blocks, f'the README has no Python block {name!r}: update CHECKS'
    assert name in checks, f'no test runs the README block {name!r}: add a check to CHECKS'
    block = blocks[name]
    too_old = _too_old(block) if os.environ.get('README_TESTS_PUBLISHED') else None
    failure = None
    try:
        checks[name](block)
    except (Exception, pytest.fail.Exception):
        # Unlike pytest's own traceback, this one doesn't show arguments, such as tokens.
        failure = traceback.format_exc()
    if failure and too_old:
        pytest.skip(too_old)
    if failure:
        pytest.fail(failure, pytrace=False)
    if too_old:
        pytest.fail(f'the README block {name!r} works, but its note is wrong: {too_old}')


def _too_old(block: Block) -> str | None:
    note = _VERSION_NOTE.search(block.code)
    if note is None:
        return None
    package, needed = note.groups()
    installed = distribution(package).version
    if Version(installed) >= Version(needed):
        return None
    return f'needs {package} {needed} or later, {installed} is installed'
