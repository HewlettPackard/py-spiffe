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

import asyncio
import logging
import re
import sys
from pathlib import Path

import pytest

import spiffe
from spiffe._logging import ContainedLogger

_logger = ContainedLogger(__name__)


class _Unprintable:
    def __str__(self) -> str:
        raise RuntimeError('no str')


def test_records_are_those_of_a_logger_called_at_the_same_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, __name__)
    error = ValueError('handled')

    line = sys._getframe().f_lineno
    _logger.debug('%s of %d', 'debug', 1)
    _logger.info('info')
    _logger.warning('warning')
    _logger.error('100%')
    try:
        raise error
    except ValueError:
        _logger.exception('exception')

    assert [(r.levelname, r.getMessage(), r.lineno - line) for r in caplog.records] == [
        ('DEBUG', 'debug of 1', 1),
        ('INFO', 'info', 2),
        ('WARNING', 'warning', 3),
        ('ERROR', '100%', 4),
        ('ERROR', 'exception', 8),
    ]
    assert {(r.name, r.pathname, r.funcName) for r in caplog.records} == {
        (__name__, __file__, sys._getframe().f_code.co_name)
    }
    assert [r.exc_info and r.exc_info[1] for r in caplog.records][-1] is error
    assert not any(r.exc_info for r in caplog.records[:-1])


def test_argument_that_cannot_be_formatted_does_not_raise() -> None:
    class Handler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            formatted.append(self.format(record))

    formatted: list[str] = []
    handler = Handler()
    logger = logging.getLogger(__name__)
    logger.addHandler(handler)
    try:
        _logger.error('%s', _Unprintable())
        _logger.error('%s', 'next')
    finally:
        logger.removeHandler(handler)

    assert formatted == ['next']


@pytest.mark.parametrize('raised', (RuntimeError, SystemExit, asyncio.CancelledError))
def test_exception_without_text_is_logged_as_its_type(
    raised: type[BaseException], caplog: pytest.LogCaptureFixture
) -> None:
    class Unprintable(ValueError):
        def __str__(self) -> str:
            raise raised('no str')

    try:
        raise Unprintable()
    except ValueError as err:
        _logger.exception('failed: %s', err)

    assert [r.getMessage() for r in caplog.records] == ['failed: Unprintable']


@pytest.mark.parametrize('raise_exceptions', (True, False))
def test_handler_still_reports_its_own_failure(
    raise_exceptions: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class Formatter(logging.Formatter):
        def format(self, record: logging.LogRecord) -> str:
            raise RuntimeError('formatter failed')

    monkeypatch.setattr(logging, 'raiseExceptions', raise_exceptions)
    handler = logging.StreamHandler()
    handler.setFormatter(Formatter())
    logger = logging.getLogger(__name__)
    logger.addHandler(handler)
    # caplog's handlers, which pytest adds to the root logger, format the record too.
    monkeypatch.setattr(logger, 'propagate', False)
    try:
        _logger.error('message')
    finally:
        logger.removeHandler(handler)

    assert ('RuntimeError: formatter failed' in capsys.readouterr().err) == raise_exceptions


def test_only_the_contained_logger_uses_logging() -> None:
    package = Path(spiffe.__file__).parent
    importing = {
        path.relative_to(package).as_posix()
        for path in package.rglob('*.py')
        if re.search(r'^\s*(import|from) logging\b', path.read_text('utf-8'), re.MULTILINE)
    }

    assert importing == {'_logging.py'}
