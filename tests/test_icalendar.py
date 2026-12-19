# tests/test_icalendar.py
"""RFC 5545 syntax and value tests: content lines, folding, TEXT, time, DURATION.

Everything here is pure -- no database, no model.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from schedule_manager.icalendar import (
    ContentLine,
    DateTimeValue,
    DurationValue,
    IcalendarParseError,
    IcalendarValueError,
    LineFolding,
    TextValue,
)


class TestContentLine:
    def test_parses_name_and_value(self):
        line = ContentLine.parse("SUMMARY:Team meeting")
        assert line.name == "SUMMARY"
        assert line.value == "Team meeting"
        assert line.parameters == ()

    def test_name_is_case_insensitive(self):
        assert ContentLine.parse("summary:x").name == "SUMMARY"

    def test_parses_parameters(self):
        line = ContentLine.parse(
            "DTSTART;TZID=America/New_York;VALUE=DATE-TIME:20261220T080000"
        )
        assert line.parameter("TZID") == "America/New_York"
        assert line.parameter("VALUE") == "DATE-TIME"

    def test_parses_multi_valued_parameter(self):
        line = ContentLine.parse('ATTENDEE;MEMBER="mailto:a@x","mailto:b@x":mailto:c@x')
        assert line.parameter_values("MEMBER") == ("mailto:a@x", "mailto:b@x")

    def test_quoted_parameter_may_contain_separators(self):
        line = ContentLine.parse('ATTENDEE;CN="Doe, John; Jr: Esq":mailto:j@x')
        assert line.parameter("CN") == "Doe, John; Jr: Esq"

    def test_value_may_contain_colons(self):
        line = ContentLine.parse("URL:https://example.com/a:b")
        assert line.value == "https://example.com/a:b"

    def test_parameter_map_takes_first_value(self):
        line = ContentLine.parse("DTSTART;TZID=Europe/Paris:20261220T080000")
        assert line.parameter_map() == {"TZID": "Europe/Paris"}

    def test_missing_value_raises(self):
        with pytest.raises(IcalendarParseError):
            ContentLine.parse("SUMMARY")

    def test_empty_name_raises(self):
        with pytest.raises(IcalendarParseError):
            ContentLine.parse(":value")

    def test_serialises_back(self):
        text = 'ATTENDEE;CN="Doe, John";RSVP=TRUE:mailto:j@example.com'
        assert ContentLine.parse(text).to_text() == text

    def test_of_quotes_values_that_need_it(self):
        line = ContentLine.of("ATTENDEE", "mailto:a@x", {"CN": "Doe, John"})
        assert line.to_text() == 'ATTENDEE;CN="Doe, John":mailto:a@x'

    def test_raw_line_break_in_value_is_refused(self):
        with pytest.raises(IcalendarValueError):
            ContentLine.of("ATTENDEE", "mailto:a@x\r\nBEGIN:VEVENT").to_text()

    def test_line_break_in_parameter_is_refused(self):
        with pytest.raises(IcalendarValueError):
            ContentLine.of("ATTENDEE", "mailto:a@x", {"CN": "a\nb"}).to_text()


class TestLineFolding:
    def test_short_line_is_one_segment(self):
        assert LineFolding.fold("SUMMARY:short") == ["SUMMARY:short"]

    def test_long_line_folds_at_75_octets(self):
        line = "DESCRIPTION:" + "x" * 200
        segments = LineFolding.fold(line)
        assert len(segments) > 1
        assert all(len(segment.encode()) <= 75 for segment in segments)
        assert segments[1].startswith(" ")
        assert "".join([segments[0]] + [s[1:] for s in segments[1:]]) == line

    def test_multibyte_characters_are_never_split(self):
        line = "SUMMARY:" + "测试日程🎉" * 30
        segments = LineFolding.fold(line)
        assert all(len(segment.encode("utf-8")) <= 75 for segment in segments)
        for segment in segments:
            segment.encode("utf-8").decode("utf-8")
        assert "".join([segments[0]] + [s[1:] for s in segments[1:]]) == line

    def test_exactly_75_octets_is_not_folded(self):
        line = "x" * 75
        assert LineFolding.fold(line) == [line]

    def test_unfold_joins_crlf_continuations(self):
        text = "SUMMARY:hello\r\n world\r\nUID:1\r\n"
        assert LineFolding.unfold(text) == ["SUMMARY:helloworld", "UID:1"]

    def test_unfold_accepts_bare_lf(self):
        assert LineFolding.unfold("SUMMARY:a\n b\n") == ["SUMMARY:ab"]

    def test_unfold_round_trips_fold(self):
        line = "DESCRIPTION:" + "中文 mixed with ascii " * 10
        folded = "\r\n".join(LineFolding.fold(line))
        assert LineFolding.unfold(folded) == [line]

    def test_continuation_without_predecessor_raises(self):
        with pytest.raises(IcalendarParseError):
            LineFolding.unfold(" leading space\r\n")


class TestTextValue:
    def test_escapes_specials(self):
        assert TextValue.escape("a\\b;c,d\ne") == "a\\\\b\\;c\\,d\\ne"

    def test_unescapes_specials(self):
        assert TextValue.unescape("a\\\\b\\;c\\,d\\ne") == "a\\b;c,d\ne"

    def test_uppercase_newline_escape_is_accepted(self):
        assert TextValue.unescape("a\\Nb") == "a\nb"

    def test_unknown_escape_keeps_character(self):
        assert TextValue.unescape("a\\zb") == "azb"

    @pytest.mark.parametrize(
        "text",
        [
            "plain",
            "semi;colon",
            "comma,here",
            "back\\slash",
            "line\nbreak",
            "unicode 测试🎉",
        ],
    )
    def test_round_trip(self, text):
        assert TextValue.unescape(TextValue.escape(text)) == text

    def test_split_list_respects_escaped_commas(self):
        assert TextValue.split_list("one,two\\,and a half,three") == [
            "one",
            "two,and a half",
            "three",
        ]

    def test_join_list_escapes_each_item(self):
        assert TextValue.join_list(["a,b", "c"]) == "a\\,b,c"


class TestDateTimeValue:
    def test_parses_date(self):
        value = DateTimeValue.parse("20261220", {"VALUE": "DATE"})
        assert value.is_date
        assert value.moment == datetime(2026, 12, 20)
        assert value.to_text() == ("20261220", {"VALUE": "DATE"})

    def test_parses_floating(self):
        value = DateTimeValue.parse("20261220T080000")
        assert not value.is_date
        assert value.tzid is None
        assert value.moment.tzinfo is None
        assert value.to_text() == ("20261220T080000", {})

    def test_parses_utc(self):
        value = DateTimeValue.parse("20261220T080000Z")
        assert value.moment.tzinfo is not None
        assert value.to_text() == ("20261220T080000Z", {})

    def test_parses_tzid(self):
        value = DateTimeValue.parse("20261220T080000", {"TZID": "America/New_York"})
        assert value.tzid == "America/New_York"
        assert value.moment.utcoffset() == timedelta(hours=-5)
        assert value.to_text() == ("20261220T080000", {"TZID": "America/New_York"})

    def test_tzid_respects_daylight_saving(self):
        summer = DateTimeValue.parse("20260720T080000", {"TZID": "America/New_York"})
        assert summer.moment.utcoffset() == timedelta(hours=-4)

    def test_from_datetime_converts_into_named_zone(self):
        moment = datetime(2026, 12, 20, 13, 0, tzinfo=UTC)
        value = DateTimeValue.from_datetime(moment, timezone_name="America/New_York")
        assert value.moment.hour == 8
        assert value.tzid == "America/New_York"

    def test_from_datetime_absolute_becomes_utc(self):
        moment = datetime(2026, 12, 20, 13, 0, tzinfo=timezone(timedelta(hours=2)))
        value = DateTimeValue.from_datetime(moment)
        assert value.moment == datetime(2026, 12, 20, 11, 0, tzinfo=UTC)
        assert value.to_text()[0].endswith("Z")

    def test_from_datetime_floating_strips_zone(self):
        moment = datetime(2026, 12, 20, 13, 0, tzinfo=UTC)
        value = DateTimeValue.from_datetime(moment, floating=True)
        assert value.moment.tzinfo is None
        assert value.moment.hour == 13

    def test_from_datetime_all_day(self):
        moment = datetime(2026, 12, 20, 13, 0, tzinfo=UTC)
        value = DateTimeValue.from_datetime(moment, all_day=True)
        assert value.is_date
        assert value.moment == datetime(2026, 12, 20)

    def test_naive_datetime_without_tzid_stays_floating(self):
        value = DateTimeValue.from_datetime(datetime(2026, 12, 20, 13, 0))
        assert value.to_text() == ("20261220T130000", {})

    def test_utc_stamp(self):
        moment = datetime(2026, 12, 20, 13, 0, tzinfo=timezone(timedelta(hours=2)))
        assert DateTimeValue.utc_stamp(moment) == "20261220T110000Z"

    def test_invalid_date_raises(self):
        with pytest.raises(IcalendarValueError):
            DateTimeValue.parse("20261340", {"VALUE": "DATE"})

    def test_invalid_datetime_raises(self):
        with pytest.raises(IcalendarValueError):
            DateTimeValue.parse("not-a-time")

    def test_unknown_tzid_raises(self):
        with pytest.raises(IcalendarValueError):
            DateTimeValue.parse("20261220T080000", {"TZID": "Mars/Olympus_Mons"})


class TestDurationValue:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("PT15M", timedelta(minutes=15)),
            ("PT1H30M", timedelta(hours=1, minutes=30)),
            ("P1D", timedelta(days=1)),
            ("P1W", timedelta(weeks=1)),
            ("P1DT2H3M4S", timedelta(days=1, hours=2, minutes=3, seconds=4)),
            ("-PT5M", timedelta(minutes=-5)),
            ("+PT5M", timedelta(minutes=5)),
            ("PT0S", timedelta(0)),
        ],
    )
    def test_parses(self, text, expected):
        assert DurationValue.parse(text) == expected

    @pytest.mark.parametrize("text", ["P", "PT", "P1W2D", "P1WT1H", "5 minutes", "P1H"])
    def test_invalid_raises(self, text):
        with pytest.raises(IcalendarValueError):
            DurationValue.parse(text)

    @pytest.mark.parametrize(
        "delta",
        [
            timedelta(0),
            timedelta(minutes=15),
            timedelta(hours=1, minutes=30),
            timedelta(days=1, hours=2, minutes=3, seconds=4),
            timedelta(minutes=-5),
            timedelta(days=7),
        ],
    )
    def test_round_trip(self, delta):
        assert DurationValue.parse(DurationValue.format(delta)) == delta

    def test_weeks_are_written_as_days(self):
        assert DurationValue.format(timedelta(weeks=1)) == "P7D"
