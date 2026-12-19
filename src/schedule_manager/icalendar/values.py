# src/schedule_manager/icalendar/values.py
"""Property value types: TEXT, DATE-TIME and DURATION (RFC 5545 section 3.3).

Each class owns one value grammar and both directions of it, so a value that
was parsed can be written back without a second implementation deciding how.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta, tzinfo

from ..timezones import ZoneResolver
from .errors import IcalendarValueError
from .lines import ContentLine


class TextValue:
    """TEXT escaping: ``\\\\``, ``\\;``, ``\\,`` and ``\\n``."""

    @classmethod
    def escape(cls, text: str) -> str:
        escaped = text.replace("\\", "\\\\")
        escaped = escaped.replace(";", "\\;")
        escaped = escaped.replace(",", "\\,")
        escaped = escaped.replace("\r\n", "\n").replace("\r", "\n")
        return escaped.replace("\n", "\\n")

    @classmethod
    def unescape(cls, text: str) -> str:
        result: list[str] = []
        index = 0
        while index < len(text):
            char = text[index]
            if char == "\\" and index + 1 < len(text):
                following = text[index + 1]
                result.append("\n" if following in ("n", "N") else following)
                index += 2
            else:
                result.append(char)
                index += 1
        return "".join(result)

    @classmethod
    def split_list(cls, text: str) -> list[str]:
        """Split an escaped TEXT list on unescaped commas and unescape each."""
        items: list[str] = []
        current: list[str] = []
        escaped = False
        for char in text:
            if escaped:
                current.append(char)
                escaped = False
            elif char == "\\":
                current.append(char)
                escaped = True
            elif char == ",":
                items.append(cls.unescape("".join(current)))
                current = []
            else:
                current.append(char)
        items.append(cls.unescape("".join(current)))
        return items

    @classmethod
    def join_list(cls, items: list[str]) -> str:
        return ",".join(cls.escape(item) for item in items)


@dataclass(frozen=True)
class DateTimeValue:
    """A DATE or DATE-TIME value.

    Three shapes are distinguished because they mean different things:

    * a DATE (``is_date``) -- an all-day value, no time zone;
    * a floating DATE-TIME -- a naive ``moment``, the same wall clock
      everywhere;
    * an absolute DATE-TIME -- ``moment`` is aware; ``tzid`` records that the
      source named a zone so the local spelling can be reproduced.
    """

    moment: datetime
    is_date: bool = False
    tzid: str | None = None

    @classmethod
    def parse(
        cls, text: str, parameters: Mapping[str, str] | None = None
    ) -> DateTimeValue:
        params = {key.upper(): value for key, value in (parameters or {}).items()}
        value_type = params.get("VALUE", "").upper()
        tzid = params.get("TZID")
        raw = text.strip()
        if not raw:
            raise IcalendarValueError("empty DATE or DATE-TIME value")
        if value_type == "DATE":
            return cls(cls.parse_date(raw), is_date=True)
        if "T" not in raw and len(raw) == 8:
            return cls(cls.parse_date(raw), is_date=True)
        if raw.endswith("Z"):
            moment = cls.parse_moment(raw[:-1]).replace(tzinfo=UTC)
            return cls(moment)
        moment = cls.parse_moment(raw)
        if tzid:
            return cls(moment.replace(tzinfo=cls.zone(tzid)), tzid=tzid)
        return cls(moment)

    @classmethod
    def parse_date(cls, text: str) -> datetime:
        try:
            return datetime.strptime(text, "%Y%m%d")
        except ValueError:
            raise IcalendarValueError(f"invalid DATE value {text!r}") from None

    @classmethod
    def parse_moment(cls, text: str) -> datetime:
        for pattern in ("%Y%m%dT%H%M%S", "%Y%m%dT%H%M"):
            try:
                return datetime.strptime(text, pattern)
            except ValueError:
                continue
        raise IcalendarValueError(f"invalid DATE-TIME value {text!r}")

    @classmethod
    def zone(cls, tzid: str) -> tzinfo:
        try:
            return ZoneResolver.resolve(tzid)
        except ValueError as exc:
            raise IcalendarValueError(str(exc)) from None

    @classmethod
    def from_datetime(
        cls,
        moment: datetime,
        *,
        timezone_name: str | None = None,
        floating: bool = False,
        all_day: bool = False,
    ) -> DateTimeValue:
        if all_day:
            day = moment.astimezone(UTC).date() if moment.tzinfo else moment.date()
            return cls(datetime.combine(day, time.min), is_date=True)
        if floating:
            return cls(moment.replace(tzinfo=None))
        if timezone_name:
            zone = cls.zone(timezone_name)
            local = (
                moment.astimezone(zone)
                if moment.tzinfo
                else moment.replace(tzinfo=zone)
            )
            return cls(local, tzid=timezone_name)
        if moment.tzinfo is None:
            return cls(moment)
        return cls(moment.astimezone(UTC))

    @classmethod
    def utc_stamp(cls, moment: datetime) -> str:
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")

    def to_text(self) -> tuple[str, dict[str, str]]:
        """Return the value text and the parameters it needs."""
        if self.is_date:
            return self.moment.strftime("%Y%m%d"), {"VALUE": "DATE"}
        if self.tzid:
            zone = self.zone(self.tzid)
            local = (
                self.moment.astimezone(zone)
                if self.moment.tzinfo
                else self.moment.replace(tzinfo=zone)
            )
            return local.strftime("%Y%m%dT%H%M%S"), {"TZID": self.tzid}
        if self.moment.tzinfo is not None:
            utc = self.moment.astimezone(UTC)
            return utc.strftime("%Y%m%dT%H%M%SZ"), {}
        return self.moment.strftime("%Y%m%dT%H%M%S"), {}

    def to_content_line(self, name: str) -> ContentLine:
        text, parameters = self.to_text()
        return ContentLine.of(name, text, parameters)


class DurationValue:
    """The DURATION grammar: ``[+-]P[nW | nD][T[nH][nM][nS]]``."""

    PATTERN = re.compile(
        r"^(?P<sign>[+-])?P"
        r"(?:(?P<weeks>\d+)W"
        r"|(?:(?P<days>\d+)D)?"
        r"(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?)$"
    )

    @classmethod
    def parse(cls, text: str) -> timedelta:
        raw = text.strip()
        match = cls.PATTERN.match(raw)
        if match is None or raw in ("P", "+P", "-P", "PT", "+PT", "-PT"):
            raise IcalendarValueError(f"invalid DURATION value {text!r}")
        parts = match.groupdict()
        has_time = any(parts[key] for key in ("hours", "minutes", "seconds"))
        if "T" in raw and not has_time:
            raise IcalendarValueError(f"invalid DURATION value {text!r}")
        if parts["weeks"] and any(
            parts[key] for key in ("days", "hours", "minutes", "seconds")
        ):
            raise IcalendarValueError(
                f"DURATION weeks cannot combine with other units: {text!r}"
            )
        delta = timedelta(
            weeks=int(parts["weeks"] or 0),
            days=int(parts["days"] or 0),
            hours=int(parts["hours"] or 0),
            minutes=int(parts["minutes"] or 0),
            seconds=int(parts["seconds"] or 0),
        )
        if not delta and not any(
            parts[key] for key in ("weeks", "days", "hours", "minutes", "seconds")
        ):
            raise IcalendarValueError(f"invalid DURATION value {text!r}")
        return -delta if parts["sign"] == "-" else delta

    @classmethod
    def format(cls, delta: timedelta) -> str:
        sign = "-" if delta < timedelta(0) else ""
        remaining = abs(delta)
        days, seconds = remaining.days, remaining.seconds
        hours, rest = divmod(seconds, 3600)
        minutes, seconds = divmod(rest, 60)
        time_part = ""
        if hours:
            time_part += f"{hours}H"
        if minutes:
            time_part += f"{minutes}M"
        if seconds or not (days or time_part):
            time_part += f"{seconds}S"
        date_part = f"{days}D" if days else ""
        suffix = f"T{time_part}" if time_part else ""
        return f"{sign}P{date_part}{suffix}"
