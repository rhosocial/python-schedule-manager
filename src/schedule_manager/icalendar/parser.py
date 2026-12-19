# src/schedule_manager/icalendar/parser.py
"""Interpreting a component tree as a typed VCALENDAR.

The builders are deliberately strict about the properties RFC 5545 makes
required (a VEVENT needs a UID, a VALARM needs ACTION and TRIGGER) and lenient
about everything else: a missing DTSTAMP falls back to "now", and unknown
properties are carried on the component instead of being dropped, so an import
followed by an export does not quietly lose data it did not understand.
"""

from __future__ import annotations

from datetime import UTC, datetime

from .components import (
    PRODID,
    Alarm,
    Attendee,
    ComponentNode,
    Organizer,
    VCalendar,
    VEvent,
)
from .errors import IcalendarParseError, IcalendarValueError
from .lines import ContentLine
from .reader import ComponentTreeReader
from .values import DateTimeValue, DurationValue, TextValue


class PropertyReader:
    """Shared conversions from a content line to a typed Python value."""

    @classmethod
    def text(cls, line: ContentLine) -> str:
        return TextValue.unescape(line.value)

    @classmethod
    def optional_text(cls, node: ComponentNode, name: str) -> str | None:
        line = node.single(name)
        return None if line is None else cls.text(line)

    @classmethod
    def date_time(cls, line: ContentLine) -> DateTimeValue:
        return DateTimeValue.parse(line.value, line.parameter_map())

    @classmethod
    def date_times(cls, line: ContentLine) -> list[DateTimeValue]:
        parameters = line.parameter_map()
        return [
            DateTimeValue.parse(item.strip(), parameters)
            for item in line.value.split(",")
            if item.strip()
        ]

    @classmethod
    def upper(cls, value: str | None) -> str | None:
        return None if value is None else value.strip().upper()

    @classmethod
    def attendee(cls, line: ContentLine) -> Attendee:
        rsvp_text = line.parameter("RSVP")
        rsvp = None if rsvp_text is None else rsvp_text.strip().upper() == "TRUE"
        return Attendee(
            uri=line.value,
            common_name=line.parameter("CN"),
            partstat=cls.upper(line.parameter("PARTSTAT")),
            role=cls.upper(line.parameter("ROLE")),
            rsvp=rsvp,
            cutype=cls.upper(line.parameter("CUTYPE")),
            language=line.parameter("LANGUAGE"),
        )


class AlarmBuilder:
    """Build a :class:`Alarm` from a VALARM node."""

    KNOWN = frozenset({"ACTION", "TRIGGER", "DESCRIPTION", "SUMMARY", "ATTENDEE"})

    def build(self, node: ComponentNode) -> Alarm:
        if node.name != "VALARM":
            raise IcalendarParseError(f"expected VALARM, got {node.name}")
        action = node.require("ACTION")
        trigger = node.require("TRIGGER")
        alarm = Alarm(
            action=PropertyReader.upper(action.value) or "DISPLAY",
            trigger=trigger.value,
            related=PropertyReader.upper(trigger.parameter("RELATED")),
            description=PropertyReader.optional_text(node, "DESCRIPTION"),
            summary=PropertyReader.optional_text(node, "SUMMARY"),
        )
        attendee = node.single("ATTENDEE")
        if attendee is not None:
            alarm.attendee = PropertyReader.attendee(attendee)
        alarm.extras = [line for line in node.properties if line.name not in self.KNOWN]
        return alarm


class VEventBuilder:
    """Build a :class:`VEvent` from a VEVENT node."""

    KNOWN = frozenset(
        {
            "UID",
            "DTSTAMP",
            "DTSTART",
            "DTEND",
            "DURATION",
            "SUMMARY",
            "DESCRIPTION",
            "LOCATION",
            "STATUS",
            "PRIORITY",
            "RRULE",
            "RDATE",
            "EXDATE",
            "CATEGORIES",
            "ORGANIZER",
            "ATTENDEE",
        }
    )

    def build(self, node: ComponentNode) -> VEvent:
        if node.name != "VEVENT":
            raise IcalendarParseError(f"expected VEVENT, got {node.name}")
        uid = node.require("UID").value.strip()
        if not uid:
            raise IcalendarParseError("VEVENT has an empty UID")
        stamp = node.single("DTSTAMP")
        dtstamp = datetime.now(UTC)
        if stamp is not None:
            parsed = PropertyReader.date_time(stamp).moment
            dtstamp = (
                parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
            )
        event = VEvent(uid=uid, dtstamp=dtstamp)
        start = node.single("DTSTART")
        end = node.single("DTEND")
        duration = node.single("DURATION")
        if end is not None and duration is not None:
            raise IcalendarParseError("VEVENT carries both DTEND and DURATION")
        if start is not None:
            event.dtstart = PropertyReader.date_time(start)
        if end is not None:
            event.dtend = PropertyReader.date_time(end)
        if duration is not None:
            event.duration = DurationValue.parse(duration.value)
        event.summary = PropertyReader.optional_text(node, "SUMMARY")
        event.description = PropertyReader.optional_text(node, "DESCRIPTION")
        event.location = PropertyReader.optional_text(node, "LOCATION")
        status = node.single("STATUS")
        event.status = None if status is None else PropertyReader.upper(status.value)
        priority = node.single("PRIORITY")
        if priority is not None:
            try:
                event.priority = int(priority.value.strip())
            except ValueError:
                raise IcalendarValueError(
                    f"invalid PRIORITY value {priority.value!r}"
                ) from None
        for rule in node.all("RRULE"):
            event.rrule = self.rule_text(rule.value)
        for line in node.all("RDATE"):
            event.rdates.extend(PropertyReader.date_times(line))
        for line in node.all("EXDATE"):
            event.exdates.extend(PropertyReader.date_times(line))
        for line in node.all("CATEGORIES"):
            event.categories.extend(TextValue.split_list(line.value))
        organizer = node.single("ORGANIZER")
        if organizer is not None:
            event.organizer = Organizer(
                uri=organizer.value, common_name=organizer.parameter("CN")
            )
        event.attendees = [
            PropertyReader.attendee(line) for line in node.all("ATTENDEE")
        ]
        for child in node.children:
            if child.name == "VALARM":
                event.alarms.append(AlarmBuilder().build(child))
        event.extras = [line for line in node.properties if line.name not in self.KNOWN]
        return event

    @classmethod
    def rule_text(cls, value: str) -> str:
        raw = value.strip()
        if raw.upper().startswith("RRULE:"):
            return raw[len("RRULE:") :]
        return raw


class VCalendarBuilder:
    """Build a :class:`VCalendar` from a VCALENDAR node."""

    KNOWN = frozenset({"VERSION", "PRODID", "CALSCALE", "METHOD"})

    def build(self, node: ComponentNode) -> VCalendar:
        if node.name != "VCALENDAR":
            raise IcalendarParseError(f"expected VCALENDAR, got {node.name}")
        version = node.single("VERSION")
        prodid = node.single("PRODID")
        calscale = node.single("CALSCALE")
        method = node.single("METHOD")
        calendar = VCalendar(
            version="2.0" if version is None else version.value.strip(),
            prodid=PRODID if prodid is None else prodid.value,
            calscale=None if calscale is None else calscale.value.strip().upper(),
            method=None if method is None else method.value.strip().upper(),
        )
        for child in node.children:
            if child.name == "VEVENT":
                calendar.events.append(VEventBuilder().build(child))
        calendar.extras = [
            line for line in node.properties if line.name not in self.KNOWN
        ]
        return calendar


class VCalendarParser:
    """Text in, :class:`VCalendar` out."""

    def parse(self, text: str) -> VCalendar:
        roots = ComponentTreeReader().read(text)
        calendars = [root for root in roots if root.name == "VCALENDAR"]
        if not calendars:
            raise IcalendarParseError("no VCALENDAR component in the stream")
        return VCalendarBuilder().build(calendars[0])
