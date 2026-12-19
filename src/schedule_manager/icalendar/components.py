# src/schedule_manager/icalendar/components.py
"""The component tree and the typed VEVENT/VCALENDAR model.

``ComponentNode`` is the syntactic tree: a component name, its properties and
its nested components, exactly as BEGIN/END delimit them.  The typed classes
(``VCalendar``, ``VEvent``, ``Alarm`` ...) are what the builders produce from
it and what the writers turn back into it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .errors import IcalendarParseError
from .lines import ContentLine
from .values import DateTimeValue

#: Product identifier written into every generated VCALENDAR.
PRODID = "-//RhoSocial//Schedule Manager//EN"


@dataclass
class ComponentNode:
    """One BEGIN/END component and everything inside it."""

    name: str
    properties: list[ContentLine] = field(default_factory=list)
    children: list[ComponentNode] = field(default_factory=list)

    def first(self, name: str) -> ContentLine | None:
        wanted = name.upper()
        for line in self.properties:
            if line.name == wanted:
                return line
        return None

    def all(self, name: str) -> list[ContentLine]:
        wanted = name.upper()
        return [line for line in self.properties if line.name == wanted]

    def single(self, name: str) -> ContentLine | None:
        """Return a property that must occur at most once."""
        matches = self.all(name)
        if len(matches) > 1:
            raise IcalendarParseError(
                f"{self.name} carries {len(matches)} {name.upper()} properties, at most one is allowed"
            )
        return matches[0] if matches else None

    def require(self, name: str) -> ContentLine:
        line = self.single(name)
        if line is None:
            raise IcalendarParseError(
                f"{self.name} is missing the required {name.upper()} property"
            )
        return line


@dataclass(frozen=True)
class Organizer:
    """An ORGANIZER cal-address and its display name."""

    uri: str
    common_name: str | None = None


@dataclass(frozen=True)
class Attendee:
    """An ATTENDEE cal-address with the scheduling parameters kept in view."""

    uri: str
    common_name: str | None = None
    partstat: str | None = None
    role: str | None = None
    rsvp: bool | None = None
    cutype: str | None = None
    language: str | None = None


@dataclass
class Alarm:
    """A VALARM that is carried through unchanged apart from the fields read."""

    action: str
    trigger: str
    related: str | None = None
    description: str | None = None
    summary: str | None = None
    attendee: Attendee | None = None
    extras: list[ContentLine] = field(default_factory=list)


@dataclass
class VEvent:
    """A VEVENT: the subset this project models plus everything unknown."""

    uid: str
    dtstamp: datetime
    dtstart: DateTimeValue | None = None
    dtend: DateTimeValue | None = None
    duration: timedelta | None = None
    summary: str | None = None
    description: str | None = None
    location: str | None = None
    status: str | None = None
    priority: int | None = None
    rrule: str | None = None
    rdates: list[DateTimeValue] = field(default_factory=list)
    exdates: list[DateTimeValue] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    organizer: Organizer | None = None
    attendees: list[Attendee] = field(default_factory=list)
    alarms: list[Alarm] = field(default_factory=list)
    extras: list[ContentLine] = field(default_factory=list)


@dataclass
class VCalendar:
    """A VCALENDAR envelope holding VEVENTs."""

    version: str = "2.0"
    prodid: str = PRODID
    calscale: str | None = "GREGORIAN"
    method: str | None = None
    events: list[VEvent] = field(default_factory=list)
    extras: list[ContentLine] = field(default_factory=list)
