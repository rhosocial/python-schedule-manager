# src/schedule_manager/permissions.py
"""The human-readable half of the permission declaration, beside ``auth.py``.

``auth.py`` owns the scope vocabulary and the tool map.  This module owns the
sentences behind those names: what holding a scope lets a caller do, who should
normally hold it, how much damage a mistake can do, and which tools enforce it.
The tool list is derived from ``auth.TOOL_SCOPES`` — never written a second time —
and ``ScheduleManifest.permissions`` takes its translated labels from here too,
so the machine-readable and human-readable declarations cannot drift.

The UI strings and the scope sentences are shipped as gettext ``.po`` catalogues
in the six UN working languages.  Loading compiles them in memory with Babel
when needed and caches per instance, with no module-level mutable state.
"""

from __future__ import annotations

import gettext
from collections.abc import Mapping
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from types import MappingProxyType

from .auth import READ, SCOPES, TOOL_SCOPES, WRITE

DEFAULT_LOCALE = "en"
SUPPORTED_LOCALES: tuple[str, ...] = ("en", "zh_CN", "ar", "fr", "ru", "es")
RTL_LOCALES: frozenset[str] = frozenset({"ar"})

#: Close languages fall back through an explicit table, never by fuzzy guessing.
NEAR_LOCALES: Mapping[str, str] = {
    "pt": "es",
    "gl": "es",
    "ca": "es",
    "uk": "ru",
    "be": "ru",
    "fa": "ar",
    "ur": "ar",
}

#: Where the six catalogues and the source template live.
LOCALES_DIR = Path(__file__).resolve().parent / "locales"

#: The msgids behind the scope labels and sentences (English is the source).
READ_LABEL = "Read schedules"
READ_ALLOWS = "Read your own schedules: get one, list, search, and see who you are."
WRITE_LABEL = "Write schedules"
WRITE_ALLOWS = "Create, update, complete and soft-delete your own schedules."

#: Representative strings the guard tests assert in every shipped catalogue.
REPRESENTATIVE_STRINGS: tuple[str, ...] = ("Permissions", READ_LABEL, WRITE_LABEL)


@dataclass(frozen=True)
class ScopeDeclaration:
    """One declared permission: the sentence behind a scope name."""

    scope: str
    label: str
    allows: str
    holder: str
    risk: str
    surfaces: tuple[str, ...] = ()

    @property
    def tools(self) -> tuple[str, ...]:
        """The MCP tools this scope gates, in the vocabulary's order."""
        return tuple(tool for tool, scope in TOOL_SCOPES.items() if scope == self.scope)


#: Every declared permission, keyed by the scope it explains.  Frozen at import
#: so a declaration cannot be added or removed behind the guard tests' back.
_DECLARATIONS: Mapping[str, ScopeDeclaration] = MappingProxyType(
    {
        READ: ScopeDeclaration(
            scope=READ,
            label=READ_LABEL,
            allows=READ_ALLOWS,
            holder="user",
            risk="low",
        ),
        WRITE: ScopeDeclaration(
            scope=WRITE,
            label=WRITE_LABEL,
            allows=WRITE_ALLOWS,
            holder="user",
            risk="medium",
        ),
    }
)


class PermissionLocale:
    """Language negotiation for the permission page's own strings.

    Explicit choice (cookie) wins over ``Accept-Language``, which wins over
    English.  Every Chinese tag maps to ``zh_CN``: modern standard Chinese is
    the only Chinese catalogue delivered.  Direction is ``rtl`` for Arabic.
    """

    __slots__ = ("cookie_name", "default")

    def __init__(self, cookie_name: str, default: str = DEFAULT_LOCALE) -> None:
        self.cookie_name = cookie_name
        self.default = default

    @staticmethod
    def match(tag: str | None) -> str | None:
        """The shipped catalogue name for *tag*, or ``None``."""
        if not tag:
            return None
        cleaned = tag.strip().replace("_", "-")
        if not cleaned:
            return None
        primary = cleaned.split("-", 1)[0].lower()
        if primary == "zh":
            return "zh_CN"
        if primary in SUPPORTED_LOCALES:
            return primary
        return NEAR_LOCALES.get(primary)

    @classmethod
    def direction(cls, locale: str | None) -> str:
        """``rtl`` for Arabic, ``ltr`` otherwise."""
        return "rtl" if cls.match(locale) in RTL_LOCALES else "ltr"

    def resolve(self, cookie: str | None, accept_language: str | None) -> str:
        """Preference cookie > ``Accept-Language`` > English."""
        return (
            self.match(cookie)
            or self._preferred(accept_language)
            or self.match(self.default)
            or DEFAULT_LOCALE
        )

    @classmethod
    def _preferred(cls, header: str | None) -> str | None:
        """The best supported catalogue in an ``Accept-Language`` list."""
        if not header:
            return None
        candidates: list[tuple[float, int, str]] = []
        for index, part in enumerate(header.split(",")):
            tag = part.strip().split(";", 1)[0]
            matched = cls.match(tag)
            if matched is None:
                continue
            quality = cls._quality(part)
            if quality > 0:
                candidates.append((quality, index, matched))
        if not candidates:
            return None
        candidates.sort(key=lambda item: (-item[0], item[1]))
        return candidates[0][2]

    @staticmethod
    def _quality(part: str) -> float:
        for parameter in part.split(";")[1:]:
            key, _, value = parameter.strip().partition("=")
            if key.lower() != "q":
                continue
            try:
                return float(value)
            except ValueError:
                return 0.0
        return 1.0


class PermissionCatalogue:
    """Compiled gettext catalogues of the permission page's strings.

    One instance lives on the presenter, so the cache belongs to an object
    rather than to a module.  A missing Babel installation falls back to
    English, matching the library's login catalogue.
    """

    __slots__ = ("_cache", "_directory")

    def __init__(self, directory: Path | None = None) -> None:
        self._directory = Path(directory) if directory is not None else LOCALES_DIR
        self._cache: dict[str, gettext.NullTranslations] = {}

    def translations(self, locale: str) -> gettext.NullTranslations:
        """The catalogue for *locale*, English when none is shipped."""
        matched = locale if locale in SUPPORTED_LOCALES else DEFAULT_LOCALE
        cached = self._cache.get(matched)
        if cached is not None:
            return cached
        compiled = self._load(matched)
        self._cache[matched] = compiled
        return compiled

    def _load(self, locale: str) -> gettext.NullTranslations:
        if locale == DEFAULT_LOCALE:
            return gettext.NullTranslations()
        source = self._directory / locale / "LC_MESSAGES" / "messages.po"
        compiled = source.with_suffix(".mo")
        if compiled.is_file():
            with compiled.open("rb") as stream:
                return gettext.GNUTranslations(stream)
        if not source.is_file():
            return gettext.NullTranslations()
        try:
            from babel.messages.mofile import write_mo
            from babel.messages.pofile import read_po
        except ImportError:
            return gettext.NullTranslations()
        with source.open("rb") as stream:
            catalog = read_po(stream)
        buffer = BytesIO()
        write_mo(buffer, catalog)
        buffer.seek(0)
        return gettext.GNUTranslations(buffer)

    def permission_labels(self, locale: str) -> dict[str, str]:
        """Translated manifest labels for every scope, from the one catalogue."""
        translate = self.translations(locale).gettext
        return {decl.scope: translate(decl.label) for decl in PermissionDeclarations.all()}


class PermissionDeclarations:
    """The one catalogue of declared permissions, ordered by ``auth.SCOPES``."""

    @staticmethod
    def all() -> tuple[ScopeDeclaration, ...]:
        """Every declaration, in the scope vocabulary's order.

        A scope without a declaration is a programming error: raising here fails
        the guard tests instead of rendering a page that silently omits a
        permission.
        """
        return tuple(_DECLARATIONS[scope] for scope in SCOPES)


__all__ = [
    "DEFAULT_LOCALE",
    "LOCALES_DIR",
    "NEAR_LOCALES",
    "READ_ALLOWS",
    "READ_LABEL",
    "REPRESENTATIVE_STRINGS",
    "RTL_LOCALES",
    "SUPPORTED_LOCALES",
    "WRITE_ALLOWS",
    "WRITE_LABEL",
    "PermissionCatalogue",
    "PermissionDeclarations",
    "PermissionLocale",
    "ScopeDeclaration",
]
