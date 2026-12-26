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

import logging
from collections.abc import Callable


def error_text(err: BaseException, to_text: Callable[[BaseException], str] = str) -> str:
    """Returns the text of an error, or the name of its type if getting the text raises.

    str() and repr() run code of the error and its arguments, which can raise anything, such as
    SystemExit. That must not keep the caller from handling the error.
    """
    try:
        return to_text(err)
    except BaseException:
        return type(err).__name__


class ContainedLogger:
    """A logger whose calls don't raise when the application's logging does.

    Filters and handlers are application code, and an Exception from one would end the watch or the
    close() that logs. It is dropped, because logging it would call the same code again.
    KeyboardInterrupt and SystemExit still propagate.

    Pass what a message includes as args: they are then formatted inside the guarded call. Exceptions
    among them are logged as their error_text.
    """

    def __init__(self, name: str) -> None:
        self._logger = logging.getLogger(name)

    def debug(self, msg: str, *args: object) -> None:
        self._log(logging.DEBUG, msg, args)

    def info(self, msg: str, *args: object) -> None:
        self._log(logging.INFO, msg, args)

    def warning(self, msg: str, *args: object) -> None:
        self._log(logging.WARNING, msg, args)

    def error(self, msg: str, *args: object) -> None:
        self._log(logging.ERROR, msg, args)

    def exception(self, msg: str, *args: object) -> None:
        """Logs an error with the traceback of the exception being handled."""
        self._log(logging.ERROR, msg, args, exc_info=True)

    def _log(
        self, level: int, msg: str, args: tuple[object, ...], exc_info: bool = False
    ) -> None:
        args = tuple(error_text(a) if isinstance(a, BaseException) else a for a in args)
        try:
            # 3: the caller of the method that called this one.
            self._logger.log(level, msg, *args, exc_info=exc_info, stacklevel=3)
        except Exception:
            pass
