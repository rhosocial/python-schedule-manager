# src/schedule_manager/icalendar/reader.py
"""Reading iCalendar text into a component tree.

This is the syntactic half of parsing: unfold, parse each content line, and
balance BEGIN/END.  Interpreting the tree is the builders' job.
"""

from __future__ import annotations

from .components import ComponentNode
from .errors import IcalendarParseError
from .lines import ContentLine, LineFolding


class ComponentTreeReader:
    """Turn an iCalendar stream into a list of top-level components."""

    def read(self, text: str) -> list[ComponentNode]:
        roots: list[ComponentNode] = []
        stack: list[ComponentNode] = []
        for number, raw in enumerate(LineFolding.unfold(text), 1):
            try:
                line = ContentLine.parse(raw)
            except IcalendarParseError as exc:
                raise IcalendarParseError(str(exc), number) from None
            if line.name == "BEGIN":
                node = ComponentNode(line.value.strip().upper())
                if stack:
                    stack[-1].children.append(node)
                else:
                    roots.append(node)
                stack.append(node)
            elif line.name == "END":
                closing = line.value.strip().upper()
                if not stack:
                    raise IcalendarParseError(f"END:{closing} without BEGIN", number)
                if stack[-1].name != closing:
                    raise IcalendarParseError(
                        f"END:{closing} closes BEGIN:{stack[-1].name}", number
                    )
                stack.pop()
            else:
                if not stack:
                    raise IcalendarParseError(
                        f"property {line.name} outside any component", number
                    )
                stack[-1].properties.append(line)
        if stack:
            raise IcalendarParseError(f"unterminated component {stack[-1].name}")
        return roots
