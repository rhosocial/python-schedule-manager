# src/schedule_manager/icalendar/writer.py
"""Writing a typed VCALENDAR back out as folded iCalendar text.

Property order is fixed rather than incidental: a round-trip test can compare
the text exactly, and a diff between two exports only shows real changes.
"""

from __future__ import annotations

from collections.abc import Sequence

from .components import Alarm, Attendee, ComponentNode, Organizer, VCalendar, VEvent
from .lines import ContentLine, LineFolding
from .values import DateTimeValue, DurationValue, TextValue


class AlarmWriter:
    """Serialise a :class:`Alarm` to a VALARM node."""

    def write(self, alarm: Alarm) -> ComponentNode:
        node = ComponentNode("VALARM")
        node.properties.append(ContentLine.of("ACTION", alarm.action))
        trigger_params = {"RELATED": alarm.related} if alarm.related else None
        node.properties.append(ContentLine.of("TRIGGER", alarm.trigger, trigger_params))
        if alarm.description is not None:
            node.properties.append(
                ContentLine.of("DESCRIPTION", TextValue.escape(alarm.description))
            )
        if alarm.summary is not None:
            node.properties.append(
                ContentLine.of("SUMMARY", TextValue.escape(alarm.summary))
            )
        if alarm.attendee is not None:
            node.properties.append(AttendeeWriter().write(alarm.attendee))
        node.properties.extend(alarm.extras)
        return node


class AttendeeWriter:
    """Serialise an :class:`Attendee` or :class:`Organizer` content line."""

    def write(self, attendee: Attendee) -> ContentLine:
        parameters: dict[str, str] = {}
        if attendee.common_name:
            parameters["CN"] = attendee.common_name
        if attendee.cutype:
            parameters["CUTYPE"] = attendee.cutype
        if attendee.role:
            parameters["ROLE"] = attendee.role
        if attendee.partstat:
            parameters["PARTSTAT"] = attendee.partstat
        if attendee.rsvp is not None:
            parameters["RSVP"] = "TRUE" if attendee.rsvp else "FALSE"
        if attendee.language:
            parameters["LANGUAGE"] = attendee.language
        return ContentLine.of("ATTENDEE", attendee.uri, parameters)

    def write_organizer(self, organizer: Organizer) -> ContentLine:
        parameters = {"CN": organizer.common_name} if organizer.common_name else None
        return ContentLine.of("ORGANIZER", organizer.uri, parameters)


class VEventWriter:
    """Serialise a :class:`VEvent` to a VEVENT node."""

    def write(self, event: VEvent) -> ComponentNode:
        node = ComponentNode("VEVENT")
        node.properties.append(ContentLine.of("UID", event.uid))
        node.properties.append(
            ContentLine.of("DTSTAMP", DateTimeValue.utc_stamp(event.dtstamp))
        )
        if event.dtstart is not None:
            node.properties.append(event.dtstart.to_content_line("DTSTART"))
        if event.dtend is not None:
            node.properties.append(event.dtend.to_content_line("DTEND"))
        if event.duration is not None:
            node.properties.append(
                ContentLine.of("DURATION", DurationValue.format(event.duration))
            )
        if event.summary is not None:
            node.properties.append(
                ContentLine.of("SUMMARY", TextValue.escape(event.summary))
            )
        if event.description is not None:
            node.properties.append(
                ContentLine.of("DESCRIPTION", TextValue.escape(event.description))
            )
        if event.location is not None:
            node.properties.append(
                ContentLine.of("LOCATION", TextValue.escape(event.location))
            )
        if event.status is not None:
            node.properties.append(ContentLine.of("STATUS", event.status))
        if event.priority is not None:
            node.properties.append(ContentLine.of("PRIORITY", str(event.priority)))
        if event.categories:
            node.properties.append(
                ContentLine.of("CATEGORIES", TextValue.join_list(event.categories))
            )
        if event.rrule is not None:
            node.properties.append(ContentLine.of("RRULE", event.rrule))
        node.properties.extend(self.recurrence_lines("RDATE", event.rdates))
        node.properties.extend(self.recurrence_lines("EXDATE", event.exdates))
        if event.organizer is not None:
            node.properties.append(AttendeeWriter().write_organizer(event.organizer))
        for attendee in event.attendees:
            node.properties.append(AttendeeWriter().write(attendee))
        node.properties.extend(event.extras)
        for alarm in event.alarms:
            node.children.append(AlarmWriter().write(alarm))
        return node

    def recurrence_lines(
        self, name: str, values: Sequence[DateTimeValue]
    ) -> list[ContentLine]:
        """Group values with identical parameters into comma-separated lines."""
        groups: dict[tuple[tuple[str, str], ...], list[str]] = {}
        parameters: dict[tuple[tuple[str, str], ...], dict[str, str]] = {}
        for value in values:
            text, params = value.to_text()
            key = tuple(sorted(params.items()))
            groups.setdefault(key, []).append(text)
            parameters[key] = params
        return [
            ContentLine.of(name, ",".join(texts), parameters[key])
            for key, texts in groups.items()
        ]


class VCalendarWriter:
    """Serialise a :class:`VCalendar` to a VCALENDAR node."""

    def write(self, calendar: VCalendar) -> ComponentNode:
        node = ComponentNode("VCALENDAR")
        node.properties.append(ContentLine.of("VERSION", calendar.version))
        node.properties.append(ContentLine.of("PRODID", calendar.prodid))
        if calendar.calscale is not None:
            node.properties.append(ContentLine.of("CALSCALE", calendar.calscale))
        if calendar.method is not None:
            node.properties.append(ContentLine.of("METHOD", calendar.method))
        node.properties.extend(calendar.extras)
        for event in calendar.events:
            node.children.append(VEventWriter().write(event))
        return node


class ComponentTreeWriter:
    """Render a component tree as folded text with CRLF line endings."""

    def write(self, nodes: Sequence[ComponentNode]) -> str:
        lines: list[str] = []
        for node in nodes:
            self.collect(node, lines)
        folded = [segment for line in lines for segment in LineFolding.fold(line)]
        return "\r\n".join(folded) + "\r\n"

    def collect(self, node: ComponentNode, lines: list[str]) -> None:
        lines.append(ContentLine.of("BEGIN", node.name).to_text())
        for line in node.properties:
            lines.append(line.to_text())
        for child in node.children:
            self.collect(child, lines)
        lines.append(ContentLine.of("END", node.name).to_text())


class IcalendarSerializer:
    """Typed VCALENDAR in, iCalendar text out."""

    def serialize(self, calendar: VCalendar) -> str:
        tree = VCalendarWriter().write(calendar)
        return ComponentTreeWriter().write([tree])
