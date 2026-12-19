# src/schedule_manager/icalendar/errors.py
"""Failures raised while reading or writing iCalendar data."""

from __future__ import annotations


class IcalendarError(Exception):
    """Base class for every iCalendar failure."""


class IcalendarParseError(IcalendarError):
    """The stream is not well-formed iCalendar."""

    def __init__(self, message: str, line_number: int | None = None) -> None:
        self.line_number = line_number
        if line_number is not None:
            message = f"line {line_number}: {message}"
        super().__init__(message)


class IcalendarValueError(IcalendarError):
    """A property value is not valid for the kind it claims."""


class IcalendarImportError(IcalendarError):
    """A VEVENT cannot be represented as a Schedule."""
