# src/schedule_manager/icalendar/mapping.py
"""Mapping between the storage model (``Schedule``) and VEVENT.

The model is a task/event hybrid with its own vocabulary, so a few values do
not map one-to-one onto RFC 5545:

* ``status`` is kept losslessly in ``X-SCHEDULE-MANAGER-STATUS`` while a
  best-effort standard ``STATUS`` is written for other calendars;
* ``priority`` is 1-5 in the model and 0-9 in RFC 5545, mapped linearly so the
  five values survive the trip;
* ``completed_at`` has no VEVENT property at all, so it travels as
  ``X-SCHEDULE-MANAGER-COMPLETED-AT``.

All-day bounds are written as DATE values.  RFC 5545 makes DTEND exclusive
while the model's ``due_time`` is a deadline, so a one-day all-day event reads
back with ``due_time`` one day past its last day; the value is mapped verbatim
rather than adjusted, because guessing which convention a caller meant is
worse than keeping both ends visible.

Anything read from a standard property is accepted on import, with the X-
property taking precedence when both are present.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, time
from typing import ClassVar
from uuid import uuid4

from ..models import Schedule
from ..models.schedule import VALID_STATUSES
from .components import Alarm, Attendee, Organizer, VCalendar, VEvent
from .errors import IcalendarImportError, IcalendarValueError
from .lines import ContentLine
from .values import DateTimeValue

#: Suffix of the UIDs this project generates.  RFC 5545 only requires global
#: uniqueness, which a random id plus this domain provides.
UID_DOMAIN = "schedule-manager"


class ScheduleEventMapper:
    """Convert a :class:`Schedule` to a :class:`VEvent` and back."""

    X_STATUS = "X-SCHEDULE-MANAGER-STATUS"
    X_COMPLETED_AT = "X-SCHEDULE-MANAGER-COMPLETED-AT"

    STATUS_TO_ICAL: ClassVar[dict[str, str]] = {
        "pending": "TENTATIVE",
        "in_progress": "CONFIRMED",
        "completed": "CONFIRMED",
        "cancelled": "CANCELLED",
    }
    ICAL_TO_STATUS: ClassVar[dict[str, str]] = {
        "TENTATIVE": "pending",
        "CONFIRMED": "in_progress",
        "CANCELLED": "cancelled",
    }
    PRIORITY_TO_ICAL: ClassVar[dict[int, int]] = {1: 1, 2: 3, 3: 5, 4: 7, 5: 9}
    ICAL_TO_PRIORITY: ClassVar[dict[int, int]] = {
        1: 1,
        2: 1,
        3: 2,
        4: 2,
        5: 3,
        6: 3,
        7: 4,
        8: 4,
        9: 5,
    }

    # -- model to VEVENT ---------------------------------------------------

    def to_event(self, schedule: Schedule, dtstamp: datetime | None = None) -> VEvent:
        stamp = dtstamp or schedule.updated_at or datetime.now(UTC)
        event = VEvent(uid=self.uid_for(schedule), dtstamp=self.as_utc(stamp))
        start, end = self.event_bounds(schedule)
        event.dtstart = self.time_value(start, schedule)
        event.dtend = self.time_value(end, schedule)
        event.summary = schedule.title
        event.description = schedule.description
        event.location = schedule.location
        event.status = self.STATUS_TO_ICAL.get(schedule.status)
        event.priority = self.PRIORITY_TO_ICAL.get(schedule.priority)
        event.categories = list(schedule.tags or [])
        if schedule.rrule:
            event.rrule = self.rule_text(schedule.rrule)
        event.rdates = [
            self.recurrence_value(item, schedule) for item in schedule.rdate or []
        ]
        event.exdates = [
            self.recurrence_value(item, schedule) for item in schedule.exdate or []
        ]
        if schedule.organizer is not None:
            event.organizer = self.organizer_to(schedule.organizer)
        event.attendees = [self.attendee_to(item) for item in schedule.attendees or []]
        event.alarms = [self.alarm_to(item) for item in schedule.alarms or []]
        event.extras.append(ContentLine.of(self.X_STATUS, schedule.status))
        if schedule.completed_at is not None:
            event.extras.append(
                ContentLine.of(self.X_COMPLETED_AT, schedule.completed_at.isoformat())
            )
        return event

    def uid_for(self, schedule: Schedule) -> str:
        if schedule.uid:
            return schedule.uid
        if schedule.id is not None:
            return f"{schedule.id}@{UID_DOMAIN}"
        return f"{uuid4().hex}@{UID_DOMAIN}"

    def event_bounds(
        self, schedule: Schedule
    ) -> tuple[datetime | None, datetime | None]:
        """Choose DTSTART and DTEND from ``start_time`` and ``due_time``.

        RFC 5545 requires DTSTART on a VEVENT, while the model allows a due
        time without a start.  A schedule with only a due time is exported as
        a zero-length event at that instant (DTSTART alone), so other
        calendars do not discard it.  A schedule with neither is exported
        without DTSTART -- the one shape no valid VEVENT can express.
        """
        if schedule.start_time is None and schedule.due_time is not None:
            return schedule.due_time, None
        return schedule.start_time, schedule.due_time

    def as_utc(self, moment: datetime) -> datetime:
        if moment.tzinfo is None:
            return moment.replace(tzinfo=UTC)
        return moment.astimezone(UTC)

    def time_value(
        self, moment: datetime | None, schedule: Schedule
    ) -> DateTimeValue | None:
        if moment is None:
            return None
        return DateTimeValue.from_datetime(
            moment,
            timezone_name=schedule.timezone,
            floating=schedule.floating,
            all_day=schedule.all_day,
        )

    def recurrence_value(self, item: object, schedule: Schedule) -> DateTimeValue:
        if not isinstance(item, str):
            raise IcalendarValueError(
                f"RDATE/EXDATE entries must be strings, got {item!r}"
            )
        raw = item.strip()
        try:
            if len(raw) == 10:
                day = date.fromisoformat(raw)
                return DateTimeValue(datetime.combine(day, time.min), is_date=True)
            moment = datetime.fromisoformat(raw)
        except ValueError:
            raise IcalendarValueError(f"invalid RDATE/EXDATE value {item!r}") from None
        return DateTimeValue.from_datetime(
            moment,
            timezone_name=schedule.timezone,
            floating=schedule.floating,
            all_day=schedule.all_day,
        )

    def rule_text(self, value: str) -> str:
        raw = value.strip()
        if raw.upper().startswith("RRULE:"):
            return raw[len("RRULE:") :]
        return raw

    def organizer_to(self, item: object) -> Organizer:
        data = self.object_data(item, "organizer")
        uri = str(data.get("uri") or "").strip()
        if not uri:
            raise IcalendarValueError("organizer needs a non-empty 'uri'")
        return Organizer(uri=uri, common_name=data.get("cn"))

    def attendee_to(self, item: object) -> Attendee:
        data = self.object_data(item, "attendee")
        uri = str(data.get("uri") or "").strip()
        if not uri:
            raise IcalendarValueError("attendee needs a non-empty 'uri'")
        return Attendee(
            uri=uri,
            common_name=data.get("cn"),
            partstat=data.get("partstat"),
            role=data.get("role"),
            rsvp=data.get("rsvp"),
            cutype=data.get("cutype"),
            language=data.get("language"),
        )

    def alarm_to(self, item: object) -> Alarm:
        data = self.object_data(item, "alarm")
        action = str(data.get("action") or "").strip()
        trigger = str(data.get("trigger") or "").strip()
        if not action or not trigger:
            raise IcalendarValueError("alarm needs 'action' and 'trigger'")
        alarm = Alarm(
            action=action.upper(),
            trigger=trigger,
            related=data.get("related"),
            description=data.get("description"),
            summary=data.get("summary"),
        )
        attendee = data.get("attendee")
        if attendee is not None:
            alarm.attendee = self.attendee_to(attendee)
        return alarm

    def object_data(self, item: object, kind: str) -> dict:
        if not isinstance(item, dict):
            raise IcalendarValueError(f"{kind} must be an object, got {item!r}")
        return item

    # -- VEVENT to model ---------------------------------------------------

    def to_schedule(self, event: VEvent) -> Schedule:
        title = (event.summary or "").strip()
        if not title:
            raise IcalendarImportError(
                f"VEVENT {event.uid} has no SUMMARY, so it has no schedule title"
            )
        start_time, timezone_name, all_day, floating = self.time_fields(event.dtstart)
        due_time = self.due_time(event)
        if (
            start_time is not None
            and due_time is not None
            and (start_time.tzinfo is None) != (due_time.tzinfo is None)
        ):
            raise IcalendarImportError(
                f"VEVENT {event.uid} mixes floating and absolute times"
            )
        return Schedule(
            uid=event.uid,
            title=title,
            description=event.description,
            location=event.location,
            status=self.status_from(event),
            priority=self.priority_from(event.priority),
            start_time=start_time,
            due_time=due_time,
            completed_at=self.completed_from(event),
            tags=event.categories,
            rrule=event.rrule,
            rdate=[self.storage_text(value) for value in event.rdates],
            exdate=[self.storage_text(value) for value in event.exdates],
            timezone=timezone_name,
            all_day=all_day,
            floating=floating,
            organizer=self.organizer_from(event),
            attendees=[self.attendee_from(item) for item in event.attendees],
            alarms=[self.alarm_from(item) for item in event.alarms],
        )

    def time_fields(
        self, value: DateTimeValue | None
    ) -> tuple[datetime | None, str | None, bool, bool]:
        if value is None:
            return None, None, False, False
        if value.is_date:
            midnight = datetime.combine(value.moment.date(), time.min, tzinfo=UTC)
            return midnight, None, True, False
        if value.tzid:
            return value.moment, value.tzid, False, False
        if value.moment.tzinfo is not None:
            return value.moment, None, False, False
        return value.moment, None, False, True

    def due_time(self, event: VEvent) -> datetime | None:
        if (
            event.dtstart is not None
            and event.dtend is not None
            and event.dtstart.is_date != event.dtend.is_date
        ):
            raise IcalendarImportError(
                f"VEVENT {event.uid} mixes DATE and DATE-TIME bounds"
            )
        if event.dtend is not None:
            return self.time_fields(event.dtend)[0]
        if event.duration is not None and event.dtstart is not None:
            return event.dtstart.moment + event.duration
        return None

    def status_from(self, event: VEvent) -> str:
        for line in event.extras:
            if line.name == self.X_STATUS and line.value in VALID_STATUSES:
                return line.value
        return self.ICAL_TO_STATUS.get((event.status or "").upper(), "pending")

    def priority_from(self, priority: int | None) -> int:
        if priority is None or priority <= 0:
            return 3
        return self.ICAL_TO_PRIORITY.get(min(priority, 9), 3)

    def completed_from(self, event: VEvent) -> datetime | None:
        for line in event.extras:
            if line.name == self.X_COMPLETED_AT:
                try:
                    return datetime.fromisoformat(line.value)
                except ValueError:
                    raise IcalendarValueError(
                        f"invalid {self.X_COMPLETED_AT} value {line.value!r}"
                    ) from None
        return None

    def storage_text(self, value: DateTimeValue) -> str:
        """Canonical text for RDATE/EXDATE storage.

        Absolute values are normalised to UTC so the same instant always has
        one spelling; the TZID is recovered from the schedule's ``timezone``
        on export.  Dates and floating times keep their wall-clock form.
        """
        if value.is_date:
            return value.moment.strftime("%Y-%m-%d")
        if value.moment.tzinfo is None:
            return value.moment.isoformat()
        return value.moment.astimezone(UTC).isoformat()

    def organizer_from(self, event: VEvent) -> dict | None:
        if event.organizer is None:
            return None
        data = {"uri": event.organizer.uri}
        if event.organizer.common_name:
            data["cn"] = event.organizer.common_name
        return data

    def attendee_from(self, attendee: Attendee) -> dict:
        data: dict = {"uri": attendee.uri}
        if attendee.common_name is not None:
            data["cn"] = attendee.common_name
        if attendee.partstat is not None:
            data["partstat"] = attendee.partstat
        if attendee.role is not None:
            data["role"] = attendee.role
        if attendee.rsvp is not None:
            data["rsvp"] = attendee.rsvp
        if attendee.cutype is not None:
            data["cutype"] = attendee.cutype
        if attendee.language is not None:
            data["language"] = attendee.language
        return data

    def alarm_from(self, alarm: Alarm) -> dict:
        data: dict = {"action": alarm.action, "trigger": alarm.trigger}
        if alarm.related is not None:
            data["related"] = alarm.related
        if alarm.description is not None:
            data["description"] = alarm.description
        if alarm.summary is not None:
            data["summary"] = alarm.summary
        if alarm.attendee is not None:
            data["attendee"] = self.attendee_from(alarm.attendee)
        return data


class ScheduleCalendarMapper:
    """Bundle schedules into a single VCALENDAR and read them back out."""

    def __init__(self, event_mapper: ScheduleEventMapper | None = None) -> None:
        self.event_mapper = event_mapper or ScheduleEventMapper()

    def to_calendar(
        self, schedules: list[Schedule], dtstamp: datetime | None = None
    ) -> VCalendar:
        return VCalendar(
            events=[self.event_mapper.to_event(s, dtstamp) for s in schedules]
        )

    def to_schedules(self, calendar: VCalendar) -> list[Schedule]:
        return [self.event_mapper.to_schedule(event) for event in calendar.events]
