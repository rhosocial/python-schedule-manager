# src/schedule_manager/icalendar/codec.py
"""The public entry point of the iCalendar layer.

``IcalendarCodec`` composes the four stages -- parse, map, map back, serialize
-- so a caller never has to know which object owns which half.  Every method is
pure: no database, no clock beyond the ``dtstamp`` a caller may pass in.
"""

from __future__ import annotations

from datetime import datetime

from ..models import Schedule
from .components import VCalendar
from .errors import IcalendarParseError
from .mapping import ScheduleCalendarMapper
from .parser import VCalendarParser
from .writer import IcalendarSerializer


class IcalendarCodec:
    """Convert between RFC 5545 text and :class:`Schedule` objects."""

    def __init__(self, calendar_mapper: ScheduleCalendarMapper | None = None) -> None:
        self.calendar_mapper = calendar_mapper or ScheduleCalendarMapper()
        self.parser = VCalendarParser()
        self.serializer = IcalendarSerializer()

    def parse(self, text: str) -> VCalendar:
        return self.parser.parse(text)

    def serialize(self, calendar: VCalendar) -> str:
        return self.serializer.serialize(calendar)

    def export_schedules(
        self, schedules: list[Schedule], dtstamp: datetime | None = None
    ) -> str:
        return self.serialize(self.calendar_mapper.to_calendar(schedules, dtstamp))

    def export_schedule(
        self, schedule: Schedule, dtstamp: datetime | None = None
    ) -> str:
        return self.export_schedules([schedule], dtstamp)

    def import_schedules(self, text: str) -> list[Schedule]:
        return self.calendar_mapper.to_schedules(self.parse(text))

    def import_schedule(self, text: str) -> Schedule:
        schedules = self.import_schedules(text)
        if not schedules:
            raise IcalendarParseError("the stream contains no VEVENT to import")
        return schedules[0]
