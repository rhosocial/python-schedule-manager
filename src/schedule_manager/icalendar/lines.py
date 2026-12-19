# src/schedule_manager/icalendar/lines.py
"""Content lines: the syntax layer of RFC 5545 (section 3.1).

A content line is ``name *(";" param) ":" value``.  Parameters may be
multi-valued and may be quoted; quoting is what lets a parameter value carry
``;``, ``:`` or ``,``.  Values are kept raw here -- TEXT escaping and the
DATE/DATE-TIME grammars belong to :mod:`schedule_manager.icalendar.values`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .errors import IcalendarParseError, IcalendarValueError


@dataclass(frozen=True)
class Parameter:
    """One ``;NAME=value,value`` parameter of a content line."""

    name: str
    values: tuple[str, ...]

    @classmethod
    def parse(cls, text: str) -> tuple[Parameter, str]:
        """Consume one parameter from ``text``, which starts after ``;``.

        Returns the parameter and the remainder, which starts at the next
        ``;`` or at the ``:`` that ends the parameter section.
        """
        name, separator, rest = text.partition("=")
        if not separator or not name:
            raise IcalendarParseError(f"malformed parameter {text!r}")
        values_text, remainder = cls.split_unquoted(rest, ";:")
        values = tuple(cls.unquote(value) for value in cls.split_values(values_text))
        return cls(name.upper(), values), remainder

    @classmethod
    def split_unquoted(cls, text: str, stops: str) -> tuple[str, str]:
        """Split at the first character in ``stops`` that is outside quotes."""
        quoted = False
        for position, char in enumerate(text):
            if char == '"':
                quoted = not quoted
            elif not quoted and char in stops:
                return text[:position], text[position:]
        return text, ""

    @classmethod
    def split_values(cls, text: str) -> list[str]:
        """Split a parameter value list on commas outside quotes."""
        values: list[str] = []
        current: list[str] = []
        quoted = False
        for char in text:
            if char == '"':
                quoted = not quoted
                current.append(char)
            elif char == "," and not quoted:
                values.append("".join(current))
                current = []
            else:
                current.append(char)
        values.append("".join(current))
        return values

    @classmethod
    def unquote(cls, value: str) -> str:
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            return value[1:-1]
        return value

    @classmethod
    def render_value(cls, value: str) -> str:
        """Quote a parameter value when the grammar requires it."""
        if "\r" in value or "\n" in value:
            raise IcalendarValueError("parameter values must not contain line breaks")
        if any(char in value for char in ':;,"'):
            if '"' in value:
                raise IcalendarValueError(
                    f"parameter value {value!r} contains a double quote and cannot be quoted"
                )
            return f'"{value}"'
        return value

    def to_text(self) -> str:
        rendered = ",".join(self.render_value(value) for value in self.values)
        return f"{self.name}={rendered}"


@dataclass(frozen=True)
class ContentLine:
    """One logical content line, unfolded and with parameters parsed."""

    name: str
    parameters: tuple[Parameter, ...] = ()
    value: str = ""

    @classmethod
    def parse(cls, text: str) -> ContentLine:
        name, remainder = Parameter.split_unquoted(text, ";:")
        if not name:
            raise IcalendarParseError(f"content line has no name: {text!r}")
        parameters: list[Parameter] = []
        while remainder.startswith(";"):
            parameter, remainder = Parameter.parse(remainder[1:])
            parameters.append(parameter)
        if not remainder.startswith(":"):
            raise IcalendarParseError(f"content line has no value: {text!r}")
        return cls(name.upper(), tuple(parameters), remainder[1:])

    @classmethod
    def of(
        cls,
        name: str,
        value: str,
        parameters: Mapping[str, str | Sequence[str]] | None = None,
    ) -> ContentLine:
        items: list[Parameter] = []
        for key, raw in (parameters or {}).items():
            values = (raw,) if isinstance(raw, str) else tuple(raw)
            items.append(Parameter(key.upper(), values))
        return cls(name.upper(), tuple(items), value)

    def parameter(self, name: str) -> str | None:
        values = self.parameter_values(name)
        return values[0] if values else None

    def parameter_values(self, name: str) -> tuple[str, ...]:
        wanted = name.upper()
        for parameter in self.parameters:
            if parameter.name == wanted:
                return parameter.values
        return ()

    def parameter_map(self) -> dict[str, str]:
        """First value of every parameter, keyed by name."""
        return {
            parameter.name: parameter.values[0]
            for parameter in self.parameters
            if parameter.values
        }

    def to_text(self) -> str:
        if "\r" in self.value or "\n" in self.value:
            raise IcalendarValueError(
                f"{self.name} value contains a raw line break; escape it first"
            )
        rendered = "".join(f";{parameter.to_text()}" for parameter in self.parameters)
        return f"{self.name}{rendered}:{self.value}"


class LineFolding:
    """Folds and unfolds content lines (RFC 5545 section 3.1).

    A physical line must not exceed 75 octets excluding the line break, and a
    continuation is marked by one leading space or tab.  Folding walks
    characters, never bytes, so a multi-byte UTF-8 sequence is never split
    across a fold.
    """

    MAX_OCTETS = 75

    @classmethod
    def fold(cls, line: str) -> list[str]:
        """Split one logical line into physical lines of at most 75 octets."""
        segments: list[str] = []
        current: list[str] = []
        used = 0
        for char in line:
            width = len(char.encode("utf-8"))
            if current and used + width > cls.MAX_OCTETS:
                segments.append("".join(current))
                current = [" "]
                used = 1
            current.append(char)
            used += width
        segments.append("".join(current))
        return segments

    @classmethod
    def unfold(cls, text: str) -> list[str]:
        """Join continuation lines, returning logical lines in order."""
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        lines: list[str] = []
        for number, raw in enumerate(normalized.split("\n"), 1):
            if raw == "":
                continue
            if raw[0] in " \t":
                if not lines:
                    raise IcalendarParseError(
                        "continuation line without a predecessor", number
                    )
                lines[-1] += raw[1:]
            else:
                lines.append(raw)
        return lines
