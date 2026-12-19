# src/schedule_manager/icalendar/__init__.py
"""RFC 5545 (iCalendar) import and export for schedules.

Layering, top to bottom:

* :mod:`~schedule_manager.icalendar.lines` -- content-line syntax and folding;
* :mod:`~schedule_manager.icalendar.values` -- TEXT, DATE-TIME, DURATION;
* :mod:`~schedule_manager.icalendar.components` -- the component tree and the
  typed VEVENT/VCALENDAR model;
* :mod:`~schedule_manager.icalendar.reader` / ``writer`` -- text <-> tree;
* :mod:`~schedule_manager.icalendar.parser` / ``writer`` -- tree <-> typed;
* :mod:`~schedule_manager.icalendar.mapping` -- typed VEVENT <-> ``Schedule``;
* :mod:`~schedule_manager.icalendar.codec` -- the composed facade.
"""

from __future__ import annotations

from .codec import IcalendarCodec
from .components import (
    PRODID,
    Alarm,
    Attendee,
    ComponentNode,
    Organizer,
    VCalendar,
    VEvent,
)
from .errors import (
    IcalendarError,
    IcalendarImportError,
    IcalendarParseError,
    IcalendarValueError,
)
from .lines import ContentLine, LineFolding, Parameter
from .mapping import ScheduleCalendarMapper, ScheduleEventMapper
from .parser import VCalendarParser
from .reader import ComponentTreeReader
from .values import DateTimeValue, DurationValue, TextValue
from .writer import ComponentTreeWriter, IcalendarSerializer

__all__ = [
    "PRODID",
    "Alarm",
    "Attendee",
    "ComponentNode",
    "ComponentTreeReader",
    "ComponentTreeWriter",
    "ContentLine",
    "DateTimeValue",
    "DurationValue",
    "IcalendarCodec",
    "IcalendarError",
    "IcalendarImportError",
    "IcalendarParseError",
    "IcalendarSerializer",
    "IcalendarValueError",
    "LineFolding",
    "Organizer",
    "Parameter",
    "ScheduleCalendarMapper",
    "ScheduleEventMapper",
    "TextValue",
    "VCalendar",
    "VCalendarParser",
    "VEvent",
]
