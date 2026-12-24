# tests/test_no_hardcoded_deployment_values.py
"""Deployment values must be configuration, never source literals.

Defaults are allowed, but only in the one module that reads the environment
(settings / config / serve / session / auth). Everything else must consume the
parsed setting. Docstrings are prose and are ignored; string constants in code
are scanned.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

#: A hostname that belongs to one deployment, not to the project.
DEPLOYMENT_MARKERS = (".rho.im",)

#: Browser cookie names shared across the identity plane.
COOKIE_NAMES = ("RHOSOCIAL_SESSION", "RHOSOCIAL_ACCESS", "csrf_token")

#: Where a default may be defined (the single reader of the environment).
DEFAULT_HOMES = ("config", "settings", "serve", "session", "auth", "credentials")


class SourceScan:
    """String constants of every module under `src`, minus docstrings."""

    def __init__(self, path: Path = SRC) -> None:
        self._path = path

    def modules(self) -> list[Path]:
        return [
            item
            for item in self._path.rglob("*.py")
            if "__pycache__" not in item.parts
        ]

    def constants(self) -> list[tuple[Path, str]]:
        found: list[tuple[Path, str]] = []
        for module in self.modules():
            tree = ast.parse(module.read_text(encoding="utf-8-sig"))
            docstrings = self._docstrings(tree)
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and id(node) not in docstrings
                ):
                    found.append((module, node.value))
        return found

    def _docstrings(self, tree: ast.AST) -> set[int]:
        owners = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ids: set[int] = set()
        for node in ast.walk(tree):
            body = getattr(node, "body", None)
            if not isinstance(node, owners) or not body:
                continue
            first = body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                ids.add(id(first.value))
        return ids


class TestDeploymentValuesAreConfigurable:
    def test_no_deployment_hostname_is_compiled_in(self) -> None:
        offenders = [
            (module, value)
            for module, value in SourceScan().constants()
            if any(marker in value for marker in DEPLOYMENT_MARKERS)
        ]

        assert offenders == [], f"deployment hostname in source: {offenders}"

    def test_a_cookie_name_is_defined_in_exactly_one_place(self) -> None:
        constants = SourceScan().constants()
        for name in COOKIE_NAMES:
            homes = [
                module
                for module, value in constants
                if value == name or value.startswith(f"{name}=") or f"={name}" in value
            ]
            assert len(homes) <= 1, f"{name} defined in several files: {homes}"
            if homes:
                assert any(
                    part in DEFAULT_HOMES for part in homes[0].parts
                ), f"{name} default outside a settings module: {homes[0]}"

    def test_no_absolute_unencrypted_url_is_compiled_in(self) -> None:
        offenders = [
            (module, value)
            for module, value in SourceScan().constants()
            if "http://" in value and "localhost" not in value and "127.0.0.1" not in value
        ]

        assert offenders == [], f"plain-http URL in source: {offenders}"
