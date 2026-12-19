# src/schedule_manager/timezones.py
"""Resolve iCalendar TZID names to real time zones.

Shared by the model (which validates a stored TZID) and the iCalendar layer
(which has to interpret one), so that a value accepted on import is also
accepted when it is written back.
"""

from __future__ import annotations

from datetime import tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dateutil.tz import gettz


class ZoneResolver:
    """Turn a TZID string into a ``tzinfo``.

    ``zoneinfo`` is tried first: it is the standard source and understands the
    IANA names RFC 5545 asks for.  ``dateutil`` is the fallback for names a
    platform database spells differently.  An unknown name is an error rather
    than a silent UTC substitution, because importing an event in the wrong
    zone moves it by hours without telling anyone.
    """

    @classmethod
    def resolve(cls, tzid: str) -> tzinfo:
        name = (tzid or "").strip()
        if not name:
            raise ValueError("TZID must not be empty")
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            fallback = gettz(name)
            if fallback is None:
                raise ValueError(f"unknown TZID {tzid!r}") from None
            return fallback

    @classmethod
    def is_known(cls, tzid: str) -> bool:
        try:
            cls.resolve(tzid)
        except ValueError:
            return False
        return True
