# src/schedule_manager/manifest.py
"""The application manifest published at ``/.well-known/agent-app.json``.

The management plane reads this document to learn what this application is,
which permissions it can judge, and where its ends are reachable.  It is
unauthenticated by design, so nothing here is a secret: it names the audience a
token belongs to, never a credential.

The models mirror the platform contract in
``rhosocial.agentplane.registry.manifest`` field for field, but they are local:
projects do not import each other's internals.  Building the document through
typed models is what keeps a typo -- an unknown key, a relative URL, a
permission outside the app id -- from being published silently.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)

from . import __version__
from .auth import APP_ID, SCOPES
from .permissions import PermissionCatalogue

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .config import IdentityConfig

SCHEMA_VERSION = 1

_APP_ID = re.compile(r"^[a-z][a-z0-9_-]*$")
_LANGUAGE = re.compile(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$")
_URL = re.compile(r"^https?://\S+$")


class ManifestModel(BaseModel):
    """Base for the manifest's value objects: immutable, tolerant readers.

    Unknown fields are ignored, matching the platform's own reader: a newer
    console may publish fields this version does not know.  A typo in this
    service's builder is still caught, because the document is constructed with
    keyword arguments rather than parsed from a mapping.
    """

    model_config = ConfigDict(extra="ignore", frozen=True)


class OwnerDescriptor(ManifestModel):
    """Who runs the application, for the operator reading the catalogue."""

    name: str = ""
    contact: str = ""


class PermissionDescriptor(ManifestModel):
    """One permission the application can judge, with its translated label."""

    name: str
    label: dict[str, str] = Field(default_factory=dict)


class WidgetDescriptor(ManifestModel):
    """One card the application offers the dashboard.

    ``summary`` returns data, ``link`` navigates, and ``embed`` is reserved for
    the sandboxed iframe contract.
    """

    id: str
    kind: str
    title: dict[str, str] = Field(default_factory=dict)
    url: str = ""
    required_permission: str | None = None
    size: str = "normal"
    refresh_seconds: int | None = Field(default=None, ge=0)

    @field_validator("id", "kind")
    @classmethod
    def not_empty(cls, value: str, info: ValidationInfo) -> str:
        if not value.strip():
            raise ValueError(f"{info.field_name} must not be empty")
        return value

    @model_validator(mode="after")
    def navigable_widgets_have_a_url(self) -> WidgetDescriptor:
        if self.kind != "summary" and not _URL.match(self.url):
            raise ValueError(f"widget {self.id!r} needs an http(s) url")
        return self


class FeedDescriptor(ManifestModel):
    """One recurring digest the application can hand the console."""

    id: str
    title: dict[str, str] = Field(default_factory=dict)
    url: str
    required_permission: str | None = None

    @field_validator("id")
    @classmethod
    def not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("id must not be empty")
        return value

    @field_validator("url")
    @classmethod
    def url_is_absolute(cls, value: str) -> str:
        if not _URL.match(value):
            raise ValueError(f"not an http(s) url: {value!r}")
        return value


class AppManifest(ManifestModel):
    """The document a domain application publishes for the management plane."""

    schema_version: int = Field(default=SCHEMA_VERSION, ge=1)
    app_id: str
    name: str
    version: str
    languages: tuple[str, ...]
    default_language: str
    source: str = ""
    license: str = ""
    owner: OwnerDescriptor = Field(default_factory=OwnerDescriptor)
    build: dict[str, str] = Field(default_factory=dict)
    entry_points: dict[str, str] = Field(default_factory=dict)
    health: dict[str, str] = Field(default_factory=dict)
    identity: dict[str, Any] = Field(default_factory=dict)
    permissions: tuple[PermissionDescriptor, ...] = ()
    widgets: tuple[WidgetDescriptor, ...] = ()
    feeds: tuple[FeedDescriptor, ...] = ()
    capabilities: dict[str, Any] = Field(default_factory=dict)

    @field_validator("app_id")
    @classmethod
    def valid_app_id(cls, value: str) -> str:
        if not _APP_ID.match(value):
            raise ValueError(f"not an app id: {value!r}")
        return value

    @field_validator("name", "version")
    @classmethod
    def not_empty(cls, value: str, info: ValidationInfo) -> str:
        if not value.strip():
            raise ValueError(f"{info.field_name} must not be empty")
        return value

    @field_validator("languages")
    @classmethod
    def valid_languages(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("languages must be a non-empty list")
        normalised = tuple(item.replace("_", "-") for item in value)
        for language in normalised:
            if not _LANGUAGE.match(language):
                raise ValueError(f"not a language tag: {language!r}")
        return normalised

    @field_validator("default_language")
    @classmethod
    def normalise_default_language(cls, value: str) -> str:
        return value.replace("_", "-")

    @field_validator("entry_points", "health")
    @classmethod
    def urls_only(cls, value: dict[str, str], info: ValidationInfo) -> dict[str, str]:
        for key, url in value.items():
            if not _URL.match(url):
                raise ValueError(f"{info.field_name}.{key} is not an http(s) url")
        return value

    @model_validator(mode="after")
    def consistent_document(self) -> AppManifest:
        if self.default_language not in self.languages:
            raise ValueError("default_language must be one of the declared languages")
        for permission in self.permissions:
            if not permission.name.startswith(f"{self.app_id}."):
                raise ValueError(
                    f"permission {permission.name!r} is outside the app id {self.app_id!r}"
                )
        return self

    def to_document(self) -> dict[str, Any]:
        """The document as JSON-serialisable data."""
        return self.model_dump(mode="json", exclude_none=True)


class ScheduleManifest:
    """Builds this application's manifest from the deployment's public URL.

    The endpoint paths live here because the manifest is what publishes them:
    the server imports them back instead of repeating the strings.
    """

    NAME = "Schedule Manager"
    SOURCE = "https://github.com/vistart/schedule-manager"
    LICENSE = "Apache-2.0"
    #: The sign-in page is the one UI this service serves, and it ships with the
    #: six UN working languages (the library's catalogues).  ``zh-CN`` is the
    #: manifest's spelling of the ``zh_CN`` catalogue directory.
    LANGUAGES: tuple[str, ...] = ("en", "zh_CN", "ar", "fr", "ru", "es")
    DEFAULT_LANGUAGE = "en"

    PATH = "/.well-known/agent-app.json"
    MCP_PATH = "/mcp"
    LIVE_PATH = "/livez"
    READY_PATH = "/readyz"

    @classmethod
    def permissions(cls) -> tuple[PermissionDescriptor, ...]:
        """One descriptor per scope, with labels from the human-readable catalogue.

        The six-language labels live beside the scope table in
        :mod:`schedule_manager.permissions`, so the manifest never keeps a
        second list of permission names or translations.
        """
        catalogue = PermissionCatalogue()
        labels = {locale: catalogue.permission_labels(locale) for locale in cls.LANGUAGES}
        return tuple(
            PermissionDescriptor(
                name=scope,
                label={locale: labels[locale][scope] for locale in cls.LANGUAGES},
            )
            for scope in SCOPES
        )

    @classmethod
    def build(
        cls, public_url: str, *, identity: IdentityConfig | None = None
    ) -> AppManifest:
        """Assemble the document for a deployment reachable at *public_url*.

        *identity* is the deployment's selected identity system, when the caller
        knows it.  The ``identity`` block is what tells the management plane how
        a token is bound: a self-issued opaque token here, or a central issuer's
        claims (``sub``, ``aud``) under ``agentplane``.  Publishing the wrong
        binding would have the console offer a login this service cannot check.
        """
        base = public_url.rstrip("/")
        described_identity = (
            {
                "binding": "token_claims",
                "issuer": identity.issuer,
                "audience": identity.audience,
                "scopes": list(SCOPES),
            }
            if identity is not None and identity.is_agentplane
            else {
                "binding": "self_issued_token",
                "audience": APP_ID,
                "scopes": list(SCOPES),
            }
        )
        return AppManifest(
            app_id=APP_ID,
            name=cls.NAME,
            version=__version__,
            languages=cls.LANGUAGES,
            default_language=cls.DEFAULT_LANGUAGE,
            source=cls.SOURCE,
            license=cls.LICENSE,
            owner=OwnerDescriptor(name="RhoSocial"),
            entry_points={"mcp": f"{base}{cls.MCP_PATH}"},
            health={
                "live": f"{base}{cls.LIVE_PATH}",
                "ready": f"{base}{cls.READY_PATH}",
            },
            identity=described_identity,
            permissions=cls.permissions(),
            capabilities={
                "directory_snapshot": identity is not None
                and identity.is_agentplane,
                "surfaces": ["mcp", "cli"],
            },
        )


__all__ = [
    "AppManifest",
    "FeedDescriptor",
    "OwnerDescriptor",
    "PermissionDescriptor",
    "ScheduleManifest",
    "WidgetDescriptor",
]
