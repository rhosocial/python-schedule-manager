# tests/test_configuration_shape.py
"""Deployment values are configuration by SHAPE, not by value.

Three structural invariants (see deploy/CONFIGURATION-POLICY.md):

1. One reader: `os.environ` / `os.getenv` appears only in the modules that own
   configuration (settings / config / serve).
2. No default outside settings: a parameter that carries a deployment value
   (cookie, issuer, audience, resource, login/public URL, domain, bind
   host/port, schema, secret, certificate path) may not have a default unless
   it is declared in a settings module.
3. Names are owned by the platform: every environment name is
   `<BRAND>_<APP>_<FIELD>`, where `<BRAND>` comes from the one bootstrap
   variable `APP_BRAND` (default `RHOSOCIAL`) and `<APP>` is this service's
   code (`SCHEDULE`). The settings module composes the name; it is not a
   literal, so `APP_BRAND=ACME` yields `ACME_SCHEDULE_<FIELD>` without patching
   code.

All three are independent of the literal, so a future hardcoded value fails the
guard wherever it appears, whatever it says.
"""

from __future__ import annotations

import ast
from pathlib import Path

from schedule_manager import config as settings

SRC = Path(__file__).resolve().parents[1] / "src"

#: The module that owns every environment name (rules 1 and 5).
SETTINGS_MODULE = SRC / "schedule_manager" / "config.py"

#: Modules allowed to read the environment (rule 1).
ENV_READERS = ("config", "settings", "serve", "cli")

#: Parameter names that carry a deployment value (rule 2).
VALUE_NAME_PARTS = (
    "cookie",
    "issuer",
    "audience",
    "resource",
    "jwks",
    "login_url",
    "public_url",
    "domain",
    "bind_host",
    "bind_port",
    "schema",
    "secret",
    "cert",
    "samesite",
)


class Module:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.text = path.read_text(encoding="utf-8-sig")
        self.tree = ast.parse(self.text)

    @property
    def is_env_reader(self) -> bool:
        return self.path.stem.startswith(ENV_READERS)

    def environment_reads(self) -> list[int]:
        accesses: list[int] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv"):
                if isinstance(node.value, ast.Name) and node.value.id == "os":
                    accesses.append(node.lineno)
            elif isinstance(node, ast.Name) and node.id == "environ":
                accesses.append(node.lineno)
        return accesses

    def environment_keys(self) -> list[ast.expr]:
        """The key expression of every ``os.environ`` read in this module."""
        keys: list[ast.expr] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Subscript) and self._is_environ(node.value):
                keys.append(node.slice)
            elif (
                isinstance(node, ast.Call)
                and self._is_lookup(node.func)
                and node.args
            ):
                keys.append(node.args[0])
        return keys

    def environment_literals(self) -> list[tuple[str, int]]:
        """Full names handed to ``os.environ`` as a literal, directly or
        through a module constant bound to one."""
        constants = self.module_constants()
        found: list[tuple[str, int]] = []
        for key in self.environment_keys():
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                found.append((key.value, key.lineno))
            elif isinstance(key, ast.Name) and key.id in constants:
                found.append((constants[key.id], key.lineno))
        return found

    def module_constants(self) -> dict[str, str]:
        """Module-level names bound to a string literal."""
        constants: dict[str, str] = {}
        for node in self.tree.body:
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    constants[target.id] = node.value.value
        return constants

    @staticmethod
    def _is_environ(node: ast.expr) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "environ"
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        )

    @classmethod
    def _is_lookup(cls, node: ast.expr) -> bool:
        """``os.environ.get`` or ``os.getenv``."""
        if not isinstance(node, ast.Attribute):
            return False
        if node.attr == "getenv":
            return isinstance(node.value, ast.Name) and node.value.id == "os"
        if node.attr != "get":
            return False
        return cls._is_environ(node.value)

    def defaulted_deployment_parameters(self) -> list[tuple[str, int]]:
        found: list[tuple[str, int]] = []
        for node in ast.walk(self.tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            arguments = node.args
            positional = list(arguments.posonlyargs) + list(arguments.args)
            defaults = [None] * (len(positional) - len(arguments.defaults))
            defaults += list(arguments.defaults)
            for parameter, default in zip(positional, defaults):
                if self._carries_a_value(default) and self._is_deployment_value(parameter.arg):
                    found.append((parameter.arg, parameter.lineno))
            for parameter, default in zip(
                arguments.kwonlyargs, arguments.kw_defaults
            ):
                if self._carries_a_value(default) and self._is_deployment_value(parameter.arg):
                    found.append((parameter.arg, parameter.lineno))
        return found

    @staticmethod
    def _carries_a_value(default) -> bool:
        """A default counts when it is a real value, not "unset"."""
        if isinstance(default, ast.Constant):
            return default.value not in (None, "", Ellipsis)
        return default is not None

    @staticmethod
    def mentions(node: ast.AST, name: str) -> bool:
        """Whether the expression refers to this identifier by name."""
        for child in ast.walk(node):
            if isinstance(child, ast.Attribute) and child.attr == name:
                return True
            if isinstance(child, ast.Name) and child.id == name:
                return True
        return False

    @staticmethod
    def _is_deployment_value(name: str) -> bool:
        return any(part in name for part in VALUE_NAME_PARTS)


class SourceScan:
    def __init__(self, path: Path = SRC) -> None:
        self._path = path

    def modules(self) -> list[Module]:
        return [
            Module(item)
            for item in self._path.rglob("*.py")
            if "__pycache__" not in item.parts
        ]


class TestConfigurationShape:
    def test_only_a_settings_module_reads_the_environment(self) -> None:
        offenders = [
            (module.path, module.environment_reads())
            for module in SourceScan().modules()
            if not module.is_env_reader and module.environment_reads()
        ]

        assert offenders == [], f"environment read outside a settings module: {offenders}"

    def test_no_deployment_parameter_has_a_default_outside_settings(self) -> None:
        offenders = [
            (module.path, name, line)
            for module in SourceScan().modules()
            if not module.is_env_reader
            for name, line in module.defaulted_deployment_parameters()
        ]

        assert offenders == [], f"defaulted deployment parameter: {offenders}"


class TestEnvironmentNameShape:
    """Rule 5: ``<BRAND>_<APP>_<FIELD>``, composed from ``APP_BRAND``."""

    def test_the_policy_table_row_is_what_the_settings_module_declares(self) -> None:
        assert settings.BRAND_ENV_VAR == "APP_BRAND"
        assert settings.DEFAULT_BRAND == "RHOSOCIAL"
        assert settings.APP_CODE == "SCHEDULE"

    def test_only_the_bootstrap_variable_is_a_literal_name(self) -> None:
        """A full name written down would ignore ``APP_BRAND``: a literal must
        be the bootstrap variable or start with the default brand."""
        module = Module(SETTINGS_MODULE)
        literals = [name for name, _ in module.environment_literals()]

        for name in literals:
            assert name == settings.BRAND_ENV_VAR or name.startswith(
                f"{settings.DEFAULT_BRAND}_{settings.APP_CODE}_"
            ), f"literal name ignores APP_BRAND: {name}"
        assert settings.BRAND_ENV_VAR in literals, "the bootstrap brand is never read"

    def test_the_composed_name_is_built_from_the_brand(self) -> None:
        """The brand segment comes from ``APP_BRAND``, not from a literal."""
        module = Module(SETTINGS_MODULE)
        composed = [
            node.value
            for node in ast.walk(module.tree)
            if isinstance(node, ast.Return) and isinstance(node.value, ast.JoinedStr)
        ]
        branded = [node for node in composed if Module.mentions(node, "brand")]

        assert branded, "no f-string composes an environment name from the brand"
        assert any(
            Module.mentions(node, "APP_CODE") for node in branded
        ), "the composed name does not carry the application segment"

    @staticmethod
    def test_every_declared_field_composes_under_the_brand() -> None:
        names = settings.EnvironmentNames(brand="ACME")
        fields = (
            settings.DB_FIELDS
            + settings.TOKEN_FIELDS
            + settings.SERVER_FIELDS
            + settings.IDENTITY_FIELDS
            + settings.LOGIN_FIELDS
            + (
                settings.DB_SCHEMA_FIELD,
                settings.LOG_LEVEL_FIELD,
                settings.POOL_MIN_FIELD,
                settings.POOL_MAX_FIELD,
            )
        )

        assert {
            names.branded(field) for field in fields
        } == {f"ACME_SCHEDULE_{field}" for field in fields}

    @staticmethod
    def test_an_unset_brand_keeps_the_default_names(monkeypatch) -> None:
        monkeypatch.delenv(settings.BRAND_ENV_VAR, raising=False)
        names = settings.EnvironmentNames.from_environment()

        assert names.brand == settings.DEFAULT_BRAND
        assert names.branded("DB_HOST") == "RHOSOCIAL_SCHEDULE_DB_HOST"
        assert names.legacy("DB_HOST") == "SCHEDULE_DB_HOST"


ISSUER = "https://id.example.com/realms/rhosocial"


def _scrub_identity_names(monkeypatch, brand: str) -> None:
    """Start from "nothing configured" for both the branded and alias names."""
    names = settings.EnvironmentNames(brand=brand)
    for field in settings.IDENTITY_FIELDS:
        monkeypatch.delenv(names.branded(field), raising=False)
        monkeypatch.delenv(names.legacy(field), raising=False)


class TestBrandSelectsTheName:
    """A deployer's `APP_BRAND` decides which name is read, with no code change."""

    def test_acme_reads_acme_prefixed_identity_names(self, monkeypatch) -> None:
        _scrub_identity_names(monkeypatch, "ACME")
        monkeypatch.setenv("APP_BRAND", "ACME")
        monkeypatch.setenv(
            "ACME_SCHEDULE_IDENTITY_SYSTEM", settings.IDENTITY_AGENTPLANE
        )
        monkeypatch.setenv("ACME_SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)

        assert settings.EnvironmentNames(brand="ACME").branded(
            settings.IDENTITY_ISSUER_FIELD
        ) == "ACME_SCHEDULE_IDENTITY_OAUTH_ISSUER"
        identity = settings.get_identity_config()

        assert identity.is_agentplane is True
        assert identity.issuer == ISSUER

    def test_the_legacy_alias_works_alone(self, monkeypatch) -> None:
        _scrub_identity_names(monkeypatch, "ACME")
        monkeypatch.delenv("APP_BRAND", raising=False)
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", settings.IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)

        assert settings.get_identity_config().issuer == ISSUER

    def test_the_legacy_alias_works_under_another_brand(self, monkeypatch) -> None:
        """The alias is the pre-brand name, not a default-brand name."""
        _scrub_identity_names(monkeypatch, "ACME")
        monkeypatch.setenv("APP_BRAND", "ACME")
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", settings.IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)

        assert settings.get_identity_config().issuer == ISSUER

    def test_the_branded_name_wins_over_the_alias(self, monkeypatch) -> None:
        _scrub_identity_names(monkeypatch, "ACME")
        monkeypatch.setenv("APP_BRAND", "ACME")
        monkeypatch.setenv(
            "ACME_SCHEDULE_IDENTITY_SYSTEM", settings.IDENTITY_AGENTPLANE
        )
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", "https://old.example.com")
        monkeypatch.setenv("ACME_SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)

        assert settings.get_identity_config().issuer == ISSUER
