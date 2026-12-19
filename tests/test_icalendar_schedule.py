# tests/test_icalendar_schedule.py
"""VEVENT parsing/serialising, Schedule mapping and the codec.

Pure as well: the Schedule objects are built in memory, never saved.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from schedule_manager.icalendar import (
    IcalendarCodec,
    IcalendarImportError,
    IcalendarParseError,
    IcalendarValueError,
    LineFolding,
    ScheduleEventMapper,
    VCalendarParser,
)
from schedule_manager.models import Schedule

TEAM_MEETING = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Example Corp//Scheduler 1.0//EN\r\n"
    "CALSCALE:GREGORIAN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:team-meeting@example.com\r\n"
    "DTSTAMP:20261220T120000Z\r\n"
    "DTSTART;TZID=America/New_York:20261220T080000\r\n"
    "DTEND;TZID=America/New_York:20261220T090000\r\n"
    "SUMMARY:Team meeting\\, quarterly\r\n"
    "DESCRIPTION:Discuss the roadmap.\\nBring notes\\; please.\r\n"
    "LOCATION:Room 1\\, HQ\r\n"
    "STATUS:CONFIRMED\r\n"
    "PRIORITY:3\r\n"
    "CATEGORIES:work,roadmap\r\n"
    "RRULE:FREQ=WEEKLY;BYDAY=MO\r\n"
    "RDATE;TZID=America/New_York:20261222T080000\r\n"
    "EXDATE;TZID=America/New_York:20261227T080000,20270103T080000\r\n"
    "ORGANIZER;CN=Alice:mailto:alice@example.com\r\n"
    "ATTENDEE;CN=Bob;PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bo\r\n"
    " b@example.com\r\n"
    "SEQUENCE:3\r\n"
    "BEGIN:VALARM\r\n"
    "ACTION:DISPLAY\r\n"
    "TRIGGER:-PT15M\r\n"
    "DESCRIPTION:Reminder\r\n"
    "END:VALARM\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

TEAM_MEETING_LINES = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Example Corp//Scheduler 1.0//EN",
    "CALSCALE:GREGORIAN",
    "BEGIN:VEVENT",
    "UID:team-meeting@example.com",
    "DTSTAMP:20261220T120000Z",
    "DTSTART;TZID=America/New_York:20261220T080000",
    "DTEND;TZID=America/New_York:20261220T090000",
    "SUMMARY:Team meeting\\, quarterly",
    "DESCRIPTION:Discuss the roadmap.\\nBring notes\\; please.",
    "LOCATION:Room 1\\, HQ",
    "STATUS:CONFIRMED",
    "PRIORITY:3",
    "CATEGORIES:work,roadmap",
    "RRULE:FREQ=WEEKLY;BYDAY=MO",
    "RDATE;TZID=America/New_York:20261222T080000",
    "EXDATE;TZID=America/New_York:20261227T080000,20270103T080000",
    "ORGANIZER;CN=Alice:mailto:alice@example.com",
    "ATTENDEE;CN=Bob;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:bob@example.com",
    "SEQUENCE:3",
    "BEGIN:VALARM",
    "ACTION:DISPLAY",
    "TRIGGER:-PT15M",
    "DESCRIPTION:Reminder",
    "END:VALARM",
    "END:VEVENT",
    "END:VCALENDAR",
]


class TestVCalendarParser:
    def test_reads_envelope(self):
        calendar = VCalendarParser().parse(TEAM_MEETING)
        assert calendar.version == "2.0"
        assert calendar.prodid == "-//Example Corp//Scheduler 1.0//EN"
        assert calendar.calscale == "GREGORIAN"
        assert len(calendar.events) == 1

    def test_reads_event_fields(self):
        event = VCalendarParser().parse(TEAM_MEETING).events[0]
        assert event.uid == "team-meeting@example.com"
        assert event.summary == "Team meeting, quarterly"
        assert event.description == "Discuss the roadmap.\nBring notes; please."
        assert event.location == "Room 1, HQ"
        assert event.status == "CONFIRMED"
        assert event.priority == 3
        assert event.categories == ["work", "roadmap"]
        assert event.rrule == "FREQ=WEEKLY;BYDAY=MO"

    def test_reads_tzid_bounds(self):
        event = VCalendarParser().parse(TEAM_MEETING).events[0]
        assert event.dtstart.tzid == "America/New_York"
        assert event.dtstart.moment.hour == 8
        assert event.dtend.moment.hour == 9

    def test_reads_recurrence_dates(self):
        event = VCalendarParser().parse(TEAM_MEETING).events[0]
        assert len(event.rdates) == 1
        assert len(event.exdates) == 2
        assert all(value.tzid == "America/New_York" for value in event.exdates)

    def test_reads_organizer_and_attendee(self):
        event = VCalendarParser().parse(TEAM_MEETING).events[0]
        assert event.organizer.uri == "mailto:alice@example.com"
        assert event.organizer.common_name == "Alice"
        attendee = event.attendees[0]
        assert attendee.uri == "mailto:bob@example.com"
        assert attendee.partstat == "ACCEPTED"
        assert attendee.role == "REQ-PARTICIPANT"
        assert attendee.rsvp is True

    def test_reads_alarm(self):
        event = VCalendarParser().parse(TEAM_MEETING).events[0]
        alarm = event.alarms[0]
        assert alarm.action == "DISPLAY"
        assert alarm.trigger == "-PT15M"
        assert alarm.description == "Reminder"

    def test_keeps_unknown_properties(self):
        event = VCalendarParser().parse(TEAM_MEETING).events[0]
        assert [line.name for line in event.extras] == ["SEQUENCE"]

    def test_missing_uid_raises(self):
        text = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        with pytest.raises(IcalendarParseError):
            VCalendarParser().parse(text)

    def test_dtend_and_duration_together_raise(self):
        text = (
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\n"
            "DTSTART:20261220T080000Z\r\nDTEND:20261220T090000Z\r\nDURATION:PT1H\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        with pytest.raises(IcalendarParseError):
            VCalendarParser().parse(text)

    def test_duplicate_dtstart_raises(self):
        text = (
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\n"
            "DTSTART:20261220T080000Z\r\nDTSTART:20261221T080000Z\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        with pytest.raises(IcalendarParseError):
            VCalendarParser().parse(text)

    def test_duration_is_read(self):
        text = (
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\n"
            "DTSTART:20261220T080000Z\r\nDURATION:PT90M\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        event = VCalendarParser().parse(text).events[0]
        assert event.duration == timedelta(minutes=90)

    def test_missing_dtstamp_defaults_to_now(self):
        text = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        event = VCalendarParser().parse(text).events[0]
        assert event.dtstamp.tzinfo is not None

    def test_no_vcalendar_raises(self):
        with pytest.raises(IcalendarParseError):
            VCalendarParser().parse("BEGIN:VEVENT\r\nEND:VEVENT\r\n")

    def test_vtimezone_is_ignored(self):
        text = (
            "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:1\r\n"
            "DTSTART;TZID=America/New_York:20261220T080000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        event = VCalendarParser().parse(text).events[0]
        assert event.dtstart.moment.hour == 8

    def test_unbalanced_end_raises(self):
        with pytest.raises(IcalendarParseError):
            VCalendarParser().parse("BEGIN:VCALENDAR\r\nEND:VEVENT\r\n")

    def test_property_outside_component_raises(self):
        with pytest.raises(IcalendarParseError):
            VCalendarParser().parse("SUMMARY:loose\r\n")


class TestSerializer:
    def test_serialises_the_parsed_calendar_line_for_line(self):
        codec = IcalendarCodec()
        text = codec.serialize(codec.parse(TEAM_MEETING))
        assert LineFolding.unfold(text) == TEAM_MEETING_LINES

    def test_output_uses_crlf(self):
        codec = IcalendarCodec()
        text = codec.serialize(codec.parse(TEAM_MEETING))
        assert "\r\n" in text
        assert text.endswith("\r\n")
        assert "\n" not in text.replace("\r\n", "")

    def test_output_respects_the_octet_limit(self):
        codec = IcalendarCodec()
        text = codec.serialize(codec.parse(TEAM_MEETING))
        assert all(len(line.encode("utf-8")) <= 75 for line in text.split("\r\n"))

    def test_round_trip_is_stable(self):
        codec = IcalendarCodec()
        first = codec.parse(TEAM_MEETING)
        second = codec.parse(codec.serialize(first))
        assert second == first


class TestScheduleEventMapper:
    def mapper(self) -> ScheduleEventMapper:
        return ScheduleEventMapper()

    def schedule(self) -> Schedule:
        return Schedule(
            id=7,
            uid="team-meeting@example.com",
            title="Team meeting",
            description="Discuss the roadmap.\nBring notes.",
            location="Room 1, HQ; Building A",
            status="in_progress",
            priority=2,
            start_time=datetime(2026, 12, 20, 13, 0, tzinfo=UTC),
            due_time=datetime(2026, 12, 20, 14, 0, tzinfo=UTC),
            timezone="America/New_York",
            tags=["work", "roadmap"],
            rrule="FREQ=WEEKLY;BYDAY=MO",
            rdate=["2026-12-22T13:00:00+00:00"],
            exdate=["2026-12-27T13:00:00+00:00"],
            organizer={"uri": "mailto:alice@example.com", "cn": "Alice"},
            attendees=[
                {
                    "uri": "mailto:bob@example.com",
                    "cn": "Bob",
                    "partstat": "ACCEPTED",
                    "role": "REQ-PARTICIPANT",
                    "rsvp": True,
                }
            ],
            alarms=[
                {"action": "DISPLAY", "trigger": "-PT15M", "description": "Reminder"}
            ],
        )

    def test_uid_is_kept(self):
        mapper = self.mapper()
        event = mapper.to_event(self.schedule())
        assert event.uid == "team-meeting@example.com"

    def test_uid_is_derived_from_id_when_absent(self):
        mapper = self.mapper()
        schedule = Schedule(id=42, title="x")
        assert mapper.to_event(schedule).uid == "42@schedule-manager"

    def test_uid_is_generated_for_unsaved_rows(self):
        mapper = self.mapper()
        uid = mapper.to_event(Schedule(title="x")).uid
        assert uid.endswith("@schedule-manager")
        assert len(uid) > len("@schedule-manager")

    def test_tzid_is_applied_to_bounds(self):
        mapper = self.mapper()
        event = mapper.to_event(self.schedule())
        assert event.dtstart.tzid == "America/New_York"
        assert event.dtstart.moment.hour == 8
        assert event.dtend.moment.hour == 9

    def test_floating_schedule_has_no_zone(self):
        mapper = self.mapper()
        schedule = Schedule(
            title="x", start_time=datetime(2026, 12, 20, 8, 0), floating=True
        )
        event = mapper.to_event(schedule)
        assert event.dtstart.moment.tzinfo is None
        assert event.dtstart.tzid is None

    def test_all_day_schedule_is_a_date(self):
        mapper = self.mapper()
        schedule = Schedule(
            title="Holiday",
            start_time=datetime(2026, 12, 20, tzinfo=UTC),
            all_day=True,
        )
        event = mapper.to_event(schedule)
        assert event.dtstart.is_date
        assert event.dtstart.to_text() == ("20261220", {"VALUE": "DATE"})

    def test_due_only_schedule_is_exported_as_a_start(self):
        mapper = self.mapper()
        moment = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
        event = mapper.to_event(Schedule(title="x", due_time=moment))
        assert event.dtstart.moment == moment
        assert event.dtend is None

    def test_text_fields_are_mapped(self):
        mapper = self.mapper()
        event = mapper.to_event(self.schedule())
        assert event.summary == "Team meeting"
        assert event.location == "Room 1, HQ; Building A"
        assert event.categories == ["work", "roadmap"]

    def test_recurrence_is_mapped(self):
        mapper = self.mapper()
        event = mapper.to_event(self.schedule())
        assert event.rrule == "FREQ=WEEKLY;BYDAY=MO"
        assert event.rdates[0].tzid == "America/New_York"
        assert event.exdates[0].tzid == "America/New_York"

    def test_rrule_prefix_is_stripped(self):
        mapper = self.mapper()
        event = mapper.to_event(Schedule(title="x", rrule="RRULE:FREQ=DAILY"))
        assert event.rrule == "FREQ=DAILY"

    def test_people_and_alarm_are_mapped(self):
        mapper = self.mapper()
        event = mapper.to_event(self.schedule())
        assert event.organizer.common_name == "Alice"
        assert event.attendees[0].partstat == "ACCEPTED"
        assert event.alarms[0].trigger == "-PT15M"

    def test_status_and_priority_survive_the_trip(self):
        mapper = self.mapper()
        for status in ("pending", "in_progress", "completed", "cancelled"):
            for priority in range(1, 6):
                schedule = Schedule(title="x", status=status, priority=priority)
                restored = mapper.to_schedule(mapper.to_event(schedule))
                assert restored.status == status
                assert restored.priority == priority

    def test_completed_at_travels_as_extension(self):
        mapper = self.mapper()
        moment = datetime(2026, 12, 20, 13, 30, tzinfo=UTC)
        schedule = Schedule(title="x", status="completed", completed_at=moment)
        restored = mapper.to_schedule(mapper.to_event(schedule))
        assert restored.completed_at == moment

    def test_schedule_round_trip(self):
        mapper = self.mapper()
        original = self.schedule()
        restored = mapper.to_schedule(
            mapper.to_event(original, dtstamp=original.updated_at)
        )
        for field in (
            "uid",
            "title",
            "description",
            "location",
            "status",
            "priority",
            "start_time",
            "due_time",
            "timezone",
            "tags",
            "rrule",
            "rdate",
            "exdate",
            "organizer",
            "attendees",
            "alarms",
        ):
            assert getattr(restored, field) == getattr(original, field), field

    def test_export_is_a_stable_golden_document(self):
        text = IcalendarCodec().export_schedule(
            self.schedule(), dtstamp=datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
        )
        assert LineFolding.unfold(text) == [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//RhoSocial//Schedule Manager//EN",
            "CALSCALE:GREGORIAN",
            "BEGIN:VEVENT",
            "UID:team-meeting@example.com",
            "DTSTAMP:20261220T120000Z",
            "DTSTART;TZID=America/New_York:20261220T080000",
            "DTEND;TZID=America/New_York:20261220T090000",
            "SUMMARY:Team meeting",
            "DESCRIPTION:Discuss the roadmap.\\nBring notes.",
            "LOCATION:Room 1\\, HQ\\; Building A",
            "STATUS:CONFIRMED",
            "PRIORITY:3",
            "CATEGORIES:work,roadmap",
            "RRULE:FREQ=WEEKLY;BYDAY=MO",
            "RDATE;TZID=America/New_York:20261222T080000",
            "EXDATE;TZID=America/New_York:20261227T080000",
            "ORGANIZER;CN=Alice:mailto:alice@example.com",
            (
                "ATTENDEE;CN=Bob;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE:"
                "mailto:bob@example.com"
            ),
            "X-SCHEDULE-MANAGER-STATUS:in_progress",
            "BEGIN:VALARM",
            "ACTION:DISPLAY",
            "TRIGGER:-PT15M",
            "DESCRIPTION:Reminder",
            "END:VALARM",
            "END:VEVENT",
            "END:VCALENDAR",
        ]

    def test_duration_becomes_due_time(self):
        mapper = self.mapper()
        event = (
            VCalendarParser()
            .parse(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:x\r\n"
                "DTSTART:20261220T080000Z\r\nDURATION:PT90M\r\n"
                "END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
            .events[0]
        )
        schedule = mapper.to_schedule(event)
        assert schedule.due_time == datetime(2026, 12, 20, 9, 30, tzinfo=UTC)

    def test_missing_summary_raises(self):
        mapper = self.mapper()
        event = (
            VCalendarParser()
            .parse(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            )
            .events[0]
        )
        with pytest.raises(IcalendarImportError):
            mapper.to_schedule(event)

    def test_mixed_floating_and_absolute_raises(self):
        mapper = self.mapper()
        event = (
            VCalendarParser()
            .parse(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:x\r\n"
                "DTSTART:20261220T080000\r\nDTEND:20261220T090000Z\r\n"
                "END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
            .events[0]
        )
        with pytest.raises(IcalendarImportError):
            mapper.to_schedule(event)

    def test_mixed_date_and_datetime_bounds_raise(self):
        mapper = self.mapper()
        event = (
            VCalendarParser()
            .parse(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:x\r\n"
                "DTSTART;VALUE=DATE:20261220\r\nDTEND:20261220T090000Z\r\n"
                "END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
            .events[0]
        )
        with pytest.raises(IcalendarImportError):
            mapper.to_schedule(event)

    def test_invalid_recurrence_entry_raises(self):
        mapper = self.mapper()
        with pytest.raises(IcalendarValueError):
            mapper.to_event(Schedule(title="x", exdate=["not-a-date"]))


class TestIcalendarCodec:
    def test_export_then_import(self):
        codec = IcalendarCodec()
        schedule = Schedule(
            id=3,
            title="Export me",
            status="pending",
            start_time=datetime(2026, 12, 20, 8, 0, tzinfo=UTC),
            due_time=datetime(2026, 12, 20, 9, 0, tzinfo=UTC),
        )
        text = codec.export_schedule(
            schedule, dtstamp=datetime(2026, 12, 20, 0, 0, tzinfo=UTC)
        )
        restored = codec.import_schedule(text)
        assert restored.title == schedule.title
        assert restored.start_time == schedule.start_time
        assert restored.due_time == schedule.due_time
        assert restored.uid == "3@schedule-manager"

    def test_multiple_events(self):
        codec = IcalendarCodec()
        text = codec.export_schedules(
            [Schedule(id=1, title="one"), Schedule(id=2, title="two")]
        )
        assert [schedule.title for schedule in codec.import_schedules(text)] == [
            "one",
            "two",
        ]

    def test_multibyte_text_is_folded_without_corruption(self):
        codec = IcalendarCodec()
        body = "中文说明 with ascii mixed in " * 10
        exported = codec.export_schedule(
            Schedule(id=5, title="多字节标题", description=body)
        )
        assert all(len(line.encode("utf-8")) <= 75 for line in exported.split("\r\n"))
        assert codec.import_schedule(exported).description == body

    def test_import_without_events_raises(self):
        codec = IcalendarCodec()
        with pytest.raises(IcalendarParseError):
            codec.import_schedule("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n")


class TestScheduleIcalendarFields:
    def test_uid_is_trimmed_and_empty_becomes_none(self):
        assert Schedule(title="x", uid="  abc  ").uid == "abc"
        assert Schedule(title="x", uid="   ").uid is None

    def test_timezone_is_validated(self):
        assert Schedule(title="x", timezone="Europe/Paris").timezone == "Europe/Paris"
        with pytest.raises(ValidationError):
            Schedule(title="x", timezone="Mars/Olympus_Mons")

    def test_organizer_shape_is_validated(self):
        assert Schedule(title="x", organizer={"uri": "mailto:a@x"}).organizer == {
            "uri": "mailto:a@x"
        }
        with pytest.raises(ValidationError):
            Schedule(title="x", organizer={"cn": "no uri"})

    def test_attendees_shape_is_validated(self):
        attendees = [{"uri": "mailto:a@x"}]
        assert Schedule(title="x", attendees=attendees).attendees == attendees
        with pytest.raises(ValidationError):
            Schedule(title="x", attendees=[{"cn": "no uri"}])

    def test_alarms_shape_is_validated(self):
        alarms = [{"action": "DISPLAY", "trigger": "-PT15M"}]
        assert Schedule(title="x", alarms=alarms).alarms == alarms
        with pytest.raises(ValidationError):
            Schedule(title="x", alarms=[{"action": "DISPLAY"}])

    def test_all_day_and_floating_are_exclusive(self):
        with pytest.raises(ValidationError):
            Schedule(title="x", all_day=True, floating=True)


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ical"


class TestGoldenFixtures:
    def codec(self) -> IcalendarCodec:
        return IcalendarCodec()

    def test_all_day_fixture(self):
        text = (FIXTURES / "all-day.ics").read_text(encoding="utf-8")
        schedule = self.codec().import_schedule(text)
        assert schedule.all_day is True
        assert schedule.floating is False
        assert schedule.start_time == datetime(2026, 12, 24, tzinfo=UTC)
        assert schedule.due_time == datetime(2026, 12, 27, tzinfo=UTC)
        exported = self.codec().export_schedule(schedule)
        assert "DTSTART;VALUE=DATE:20261224" in exported
        assert "DTEND;VALUE=DATE:20261227" in exported

    def test_floating_fixture(self):
        text = (FIXTURES / "floating.ics").read_text(encoding="utf-8")
        schedule = self.codec().import_schedule(text)
        assert schedule.floating is True
        assert schedule.all_day is False
        assert schedule.start_time == datetime(2026, 12, 20, 9, 0)
        assert schedule.due_time == datetime(2026, 12, 20, 10, 0)
        assert schedule.description == "Meet at the corner café; bring a notebook."
        exported = self.codec().export_schedule(schedule)
        assert "DTSTART:20261220T090000" in exported
        assert "Z" not in exported.split("DTSTART:")[1].split("\r\n")[0]

    def test_folded_fixture(self):
        text = (FIXTURES / "folded.ics").read_text(encoding="utf-8")
        schedule = self.codec().import_schedule(text)
        assert schedule.title == (
            "Quarterly review 中文说明 with a deliberately long value that must be folded"
        )
        assert schedule.alarms[0]["related"] == "END"
        assert schedule.alarms[0]["trigger"] == "-PT10M"
        exported = self.codec().export_schedule(schedule)
        assert "TRIGGER;RELATED=END:-PT10M" in exported

    @pytest.mark.parametrize("name", ["all-day.ics", "floating.ics", "folded.ics"])
    def test_fixture_round_trips_through_the_typed_model(self, name):
        codec = self.codec()
        first = codec.import_schedule((FIXTURES / name).read_text(encoding="utf-8"))
        second = codec.import_schedule(codec.export_schedule(first))
        fields = (
            "uid",
            "title",
            "description",
            "location",
            "status",
            "priority",
            "start_time",
            "due_time",
            "completed_at",
            "tags",
            "rrule",
            "rdate",
            "exdate",
            "timezone",
            "all_day",
            "floating",
            "organizer",
            "attendees",
            "alarms",
        )
        for field in fields:
            assert getattr(second, field) == getattr(first, field), field
