"""
src/core/gateway/concepts.py

Neutral gateway concepts: the shapes in which every gateway adapter answers the
tests that audit the gateway configuration.

A test asks an adapter for one concept at a time (backend timeouts, circuit
breakers, health checks, request signing policies, routes, configuration text
values, live health of the targets, rate limits, body-size limits). The
adapter reads the gateway in its own way (Admin API, Control API,
configuration file) and answers with a ConceptRead:

    read            the items found; an empty tuple means "read, nothing
                    configured";
    not_supported   the gateway has no such concept;
    not_accessible  the concept exists but cannot be read (permissions, an
                    interface not configured or not exposed).

The tests never see a gateway's own objects or field names, so the same test
runs on any gateway that has an adapter. The fields, and how Kong and APISIX
map onto them, are decided in docs/04-architecture/05-design-decisions.md, D7.

Configuration values hold secrets as SecretStr: printed, logged or serialized
they show as '**********'; a test that scans them asks for the value
explicitly (get_secret_value()).

Dependency rule: this module imports only from the standard library and
pydantic.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Generic, TypeVar

from pydantic import BaseModel, Field, SecretStr, computed_field, model_validator

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class ConceptStatus(StrEnum):
    """Outcome of reading a concept from a gateway."""

    READ = "read"
    NOT_SUPPORTED = "not_supported"
    NOT_ACCESSIBLE = "not_accessible"


class ConceptScope(StrEnum):
    """What a setting applies to."""

    GLOBAL = "global"
    BACKEND = "backend"
    ROUTE = "route"


class ConfigValueKind(StrEnum):
    """Type of gateway object that holds a configuration text value."""

    BACKEND = "backend"
    PLUGIN = "plugin"
    CLIENT_CREDENTIAL = "client_credential"


class TargetState(StrEnum):
    """Live health state of one target of a backend."""

    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"
    PARTIALLY_HEALTHY = "partially_healthy"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Outcome of a reader
# ---------------------------------------------------------------------------

ItemT = TypeVar("ItemT", bound=BaseModel)


class ConceptRead(BaseModel, Generic[ItemT]):
    """
    Answer of an adapter reader for one concept.

    Build it with read(), not_supported() or not_accessible(): a status other
    than READ needs a reason and carries no items; READ carries no reason.
    """

    model_config = {"frozen": True, "extra": "forbid"}

    status: ConceptStatus = Field(description="Outcome of the read.")
    items: tuple[ItemT, ...] = Field(
        default=(),
        description="Items found (status READ only); empty means nothing configured.",
    )
    reason: str | None = Field(
        default=None,
        description="Why the concept was not read (status other than READ only).",
    )

    @model_validator(mode="after")
    def _status_matches_content(self) -> ConceptRead[ItemT]:
        """Reject a reason on READ, or a missing reason or any item otherwise."""
        if self.status == ConceptStatus.READ:
            if self.reason is not None:
                raise ValueError("a concept read carries no reason")
        else:
            if not self.reason or not self.reason.strip():
                raise ValueError(f"status '{self.status.value}' requires a reason")
            if self.items:
                raise ValueError(f"status '{self.status.value}' carries no items")
        return self

    @classmethod
    def read(cls, items: tuple[ItemT, ...]) -> ConceptRead[ItemT]:
        """
        Build the answer for a concept that was read.

        Args:
            items: The items found (empty when nothing is configured).

        Returns:
            A ConceptRead with status READ.
        """
        return cls(status=ConceptStatus.READ, items=items)

    @classmethod
    def not_supported(cls, reason: str) -> ConceptRead[ItemT]:
        """
        Build the answer for a concept the gateway does not have.

        Args:
            reason: Why the gateway has no such concept.

        Returns:
            A ConceptRead with status NOT_SUPPORTED.
        """
        return cls(status=ConceptStatus.NOT_SUPPORTED, reason=reason)

    @classmethod
    def not_accessible(cls, reason: str) -> ConceptRead[ItemT]:
        """
        Build the answer for a concept that exists but cannot be read.

        Args:
            reason: What is missing (permission, address of an interface, ...).

        Returns:
            A ConceptRead with status NOT_ACCESSIBLE.
        """
        return cls(status=ConceptStatus.NOT_ACCESSIBLE, reason=reason)


# ---------------------------------------------------------------------------
# Concepts
# ---------------------------------------------------------------------------

_SOURCE_DESCRIPTION: str = "Reference to the gateway's own object, for the evidence."
# The range of HTTP status codes (RFC 9110 section 15).
_HTTP_STATUS_MIN: int = 100
_HTTP_STATUS_MAX: int = 599


_TIMEOUT_VALUES: str = "0: no bound; None: not stated, value unknown."


class BackendTimeout(BaseModel):
    """Timeouts towards a backend, or towards a backend from one route."""

    model_config = {"frozen": True, "extra": "forbid"}

    scope: ConceptScope = Field(
        description="BACKEND (all requests to it) or ROUTE (that route only)."
    )
    name: str = Field(min_length=1, description="Backend or route name.")
    connect_seconds: float | None = Field(
        ge=0,
        description=f"Maximum time to open the connection; {_TIMEOUT_VALUES}",
    )
    send_seconds: float | None = Field(
        ge=0,
        description=f"Maximum time between two writes; {_TIMEOUT_VALUES}",
    )
    read_seconds: float | None = Field(
        ge=0,
        description=f"Maximum time between two reads; {_TIMEOUT_VALUES}",
    )
    defaulted: tuple[str, ...] = Field(
        default=(),
        description=(
            "The fields above (`connect_seconds`, `send_seconds`, `read_seconds`) whose value "
            "the configuration does not set and the adapter states as the gateway's own default."
        ),
    )
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)


class CircuitBreaker(BaseModel):
    """A circuit breaker: stops sending requests to a failing backend for a time."""

    model_config = {"frozen": True, "extra": "forbid"}

    scope: ConceptScope = Field(description="Where the breaker applies.")
    name: str = Field(min_length=1, description="Backend or route name.")
    enabled: bool = Field(description="Whether the breaker is active.")
    failure_threshold: int | None = Field(
        ge=0, description="Failures before the circuit opens; None: not stated by the gateway."
    )
    failure_statuses: tuple[int, ...] = Field(description="HTTP statuses counted as failures.")
    open_seconds: float | None = Field(
        ge=0, description="How long the circuit stays open (at most); None: not stated."
    )
    recovery_successes: int | None = Field(
        ge=0, description="Successes needed to close the circuit; None: not stated."
    )
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)


class PassiveCheck(BaseModel):
    """Failure thresholds a gateway observes on real traffic to exclude a target."""

    model_config = {"frozen": True, "extra": "forbid"}

    http_failures: int | None = Field(ge=0, description="HTTP failures before exclusion.")
    tcp_failures: int | None = Field(ge=0, description="TCP failures before exclusion.")
    timeouts: int | None = Field(ge=0, description="Timeouts before exclusion.")
    failure_statuses: tuple[int, ...] = Field(description="HTTP statuses counted as failures.")


class ActiveCheck(BaseModel):
    """Periodic probe a gateway sends to the targets of a backend."""

    model_config = {"frozen": True, "extra": "forbid"}

    healthy_interval_seconds: float | None = Field(
        ge=0, description="Probe interval for healthy targets; 0 or None: not probed."
    )
    unhealthy_interval_seconds: float | None = Field(
        ge=0, description="Probe interval for unhealthy targets; 0 or None: not probed."
    )
    http_path: str | None = Field(description="Path of the probe request.")
    unhealthy_http_failures: int | None = Field(
        ge=0,
        description=(
            "Failed probes (HTTP) before a target is marked unhealthy; 0: not counted (Kong's "
            "default); None: not stated, the gateway's own default applies."
        ),
    )
    unhealthy_tcp_failures: int | None = Field(
        ge=0, description="Failed probes (TCP) before unhealthy; 0: not counted; None: not stated."
    )
    unhealthy_timeouts: int | None = Field(
        ge=0, description="Probe timeouts before unhealthy; 0: not counted; None: not stated."
    )
    healthy_successes: int | None = Field(
        ge=0,
        description=(
            "Successful probes before an unhealthy target is healthy again; 0: never (Kong's "
            "default); None: not stated, the gateway's own default applies."
        ),
    )

    @property
    def counts_failures(self) -> bool:
        """Whether a failed probe can mark a target unhealthy (a threshold above zero)."""
        thresholds = (
            self.unhealthy_http_failures,
            self.unhealthy_tcp_failures,
            self.unhealthy_timeouts,
        )
        return any(value is None or value > 0 for value in thresholds)


class HealthCheck(BaseModel):
    """Health checks of one backend."""

    model_config = {"frozen": True, "extra": "forbid"}

    scope: ConceptScope = Field(description="BACKEND.")
    name: str = Field(min_length=1, description="Backend name.")
    passive: PassiveCheck | None = Field(description="Passive checks; None: not configured.")
    active: ActiveCheck | None = Field(description="Active checks; None: not configured.")
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def recovers_automatically(self) -> bool:
        """
        Whether an excluded target comes back by itself.

        Only active checks on unhealthy targets re-enable a target: passive
        checks alone never do (Kong and APISIX documentation), and only when a
        successful probe counts (Kong's `healthy.successes` defaults to 0, never).
        """
        if self.active is None:
            return False
        interval = self.active.unhealthy_interval_seconds
        successes = self.active.healthy_successes
        return interval is not None and interval > 0 and (successes is None or successes > 0)


class SigningPolicy(BaseModel):
    """A request signing (HMAC) policy."""

    model_config = {"frozen": True, "extra": "forbid"}

    scope: ConceptScope = Field(description="GLOBAL, BACKEND or ROUTE.")
    name: str = Field(min_length=1, description="Backend or route name; 'global' for GLOBAL.")
    enabled: bool = Field(description="Whether the policy is active.")
    algorithms: tuple[str, ...] | None = Field(
        description=(
            "Allowed algorithms, standard names such as 'hmac-sha256'; None: not stated by "
            "the gateway (an empty tuple means none allowed)."
        )
    )
    replay_window_seconds: float | None = Field(
        ge=0,
        description=(
            "Allowed clock difference against replay; None: not stated, or no window at "
            "all (replay_unlimited)."
        ),
    )
    replay_unlimited: bool = Field(
        description=(
            "True when the gateway does not check the request's date at all, so a captured "
            "signed request can be replayed at any time."
        )
    )
    required_signed_headers: tuple[str, ...] = Field(
        description="Headers the client must include in the signature."
    )
    body_signed: bool | None = Field(
        description=(
            "Whether a changed body is refused: the body checked against a digest the signature "
            "must cover (an unsigned digest is recomputed by whoever changes the body); None: not "
            "stated."
        )
    )
    target_signed: bool | None = Field(
        default=None,
        description=(
            "Whether the signature must cover the request's method and path; None: not stated."
        ),
    )
    date_signed: bool | None = Field(
        default=None,
        description=(
            "Whether the date the replay window is checked against must be in the signature "
            "(every date header the gateway accepts); False: an unsigned fresh date passes the "
            "check, so a captured request can be replayed; None: not stated."
        ),
    )
    optional: bool = Field(
        default=False,
        description=(
            "True when a request without a valid signature is let through as an anonymous "
            "consumer instead of refused."
        ),
    )
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)


class RouteMatch(StrEnum):
    """
    How a gateway matches one path of a route.

    Each adapter translates its gateway's own syntax into this vocabulary
    (Kong writes a regular expression as "~<expression>", APISIX a prefix as
    "<path>*"), so that a test comparing routes with a specification needs to
    know nothing about the gateway.
    """

    PREFIX = "PREFIX"
    """Every path starting with the value."""

    EXACT = "EXACT"
    """Only the value itself."""

    REGEX = "REGEX"
    """Every path the value, a regular expression, matches."""


class RoutePath(BaseModel):
    """One path of a route: the value as the gateway states it, and how it matches."""

    model_config = {"frozen": True, "extra": "forbid"}

    value: str = Field(min_length=1, description="The path, without the gateway's own syntax.")
    match: RouteMatch = Field(description="`PREFIX`, `EXACT` or `REGEX`.")


class GatewayRoute(BaseModel):
    """A route exposed by the gateway (minimal form)."""

    model_config = {"frozen": True, "extra": "forbid"}

    name: str = Field(min_length=1, description="Route name, or its id when unnamed.")
    paths: tuple[RoutePath, ...] = Field(
        description="Paths the route exposes, and how each matches."
    )
    methods: tuple[str, ...] = Field(description="Allowed methods; empty means all.")
    hosts: tuple[str, ...] = Field(
        default=(), description="Hosts the route is restricted to; empty means any."
    )
    backend: str | None = Field(
        description="Name of the backend the route sends to (same names as the other concepts)."
    )
    enabled: bool = Field(description="Whether the route is active.")
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)


class ConfigValue(BaseModel):
    """A text value of the gateway configuration, scanned for credentials."""

    model_config = {"frozen": True, "extra": "forbid"}

    kind: ConfigValueKind = Field(description="Type of object that holds the value.")
    location: str = Field(min_length=1, description="Which object, e.g. 'service forgejo-service'.")
    key: str = Field(min_length=1, description="Where the value is inside the object, e.g. 'url'.")
    value: SecretStr = Field(description="The text; shown masked unless asked for explicitly.")
    enabled: bool = Field(
        default=True,
        description=(
            "Whether the object holding the value is active. A disabled plugin's value is still "
            "configuration (a credential in it is still exposed), but it enforces nothing."
        ),
    )


class RateWindow(BaseModel):
    """One count of a rate limit: at most `requests` requests every `seconds` seconds."""

    model_config = {"frozen": True, "extra": "forbid"}

    requests: int = Field(ge=1, description="Requests allowed in one window.")
    seconds: float = Field(
        gt=0,
        description=(
            "Length of the window, in seconds; for a calendar window (a month, a year) its "
            "shortest length."
        ),
    )


class RateLimit(BaseModel):
    """A limit on the rate of requests, applying to every client of its scope."""

    model_config = {"frozen": True, "extra": "forbid"}

    scope: ConceptScope = Field(description="GLOBAL, BACKEND or ROUTE.")
    name: str = Field(min_length=1, description="Backend or route name; 'global' for GLOBAL.")
    enabled: bool = Field(description="Whether the limit is active.")
    windows: tuple[RateWindow, ...] = Field(
        description=(
            "The counts the gateway applies together: a request over any one of them is "
            "refused. Empty: the gateway limits the rate in a way that is not a count per "
            "window (a leaky bucket that slows requests down), or with numbers the "
            "configuration does not state (taken from the request), or for part of the "
            "traffic only."
        )
    )
    shared_counter: bool | None = Field(
        description=(
            "True when every node of the gateway counts against one counter updated on each "
            "request; False when each node keeps its own counter, or the shared one is updated "
            "only periodically, so a client whose requests are spread over several nodes can "
            "pass the stated count; None: not stated."
        )
    )
    refusal_status: int | None = Field(
        ge=_HTTP_STATUS_MIN,
        le=_HTTP_STATUS_MAX,
        description="The HTTP status of a request refused over the limit; None: not stated.",
    )
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)


def http_status(value: object) -> int | None:
    """An HTTP status from a configuration value (an integral number 100-599), else None."""
    if isinstance(value, bool) or not isinstance(value, int | float) or value != int(value):
        return None
    status = int(value)
    return status if _HTTP_STATUS_MIN <= status <= _HTTP_STATUS_MAX else None


class BodySizeLimit(BaseModel):
    """A limit on the size of a request body, applying to every client of its scope."""

    model_config = {"frozen": True, "extra": "forbid"}

    scope: ConceptScope = Field(description="GLOBAL, BACKEND or ROUTE.")
    name: str = Field(min_length=1, description="Backend or route name; 'global' for GLOBAL.")
    enabled: bool = Field(description="Whether the limit is active.")
    max_bytes: int | None = Field(
        ge=1,
        description=(
            "The largest body accepted, in bytes, converted from the gateway's own unit; None: "
            "a limit the configuration states for part of the traffic only."
        ),
    )
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)


# The parts of a request a shipped log record can carry, written
# '<kind>:<name>' with the name lowercased, or '<kind>:*' for every one of a
# kind (ShippedRequest).
REQUEST_PART_HEADER: str = "header"
REQUEST_PART_QUERY: str = "query"
REQUEST_PART_COOKIE: str = "cookie"
REQUEST_PART_EVERY: str = "*"


def request_part(kind: str, name: str) -> str:
    """
    Write one part of a request as ShippedRequest lists it.

    Args:
        kind: REQUEST_PART_HEADER, REQUEST_PART_QUERY or REQUEST_PART_COOKIE.
        name: The header, query parameter or cookie name, or REQUEST_PART_EVERY.

    Returns:
        '<kind>:<name>', the name lowercased.
    """
    return f"{kind}:{name.lower()}"


class ShippedRequest(BaseModel):
    """
    What of the request a log shipper's record carries in clear.

    Each part is written by request_part(). A part in `removed` is taken out
    or replaced before the record is built, for all the traffic the shipper
    logs; one in `removed_in_part` may be, for part of it only (a setting on
    another scope) or not wholly (a pattern replacing part of the value).
    """

    model_config = {"frozen": True, "extra": "forbid"}

    carries: tuple[str, ...] = Field(
        description="The parts the record carries: 'header:<name>', 'query:<name>', "
        "'cookie:<name>', or '<kind>:*' for every one of a kind."
    )
    removed: tuple[str, ...] = Field(
        default=(), description="Parts removed or replaced for all the traffic it logs."
    )
    removed_in_part: tuple[str, ...] = Field(
        default=(), description="Parts a setting may remove for part of that traffic only."
    )


class LogShipper(BaseModel):
    """A plugin that ships request logs to a system apart from the gateway."""

    model_config = {"frozen": True, "extra": "forbid"}

    scope: ConceptScope = Field(description="GLOBAL, BACKEND or ROUTE.")
    name: str = Field(min_length=1, description="Backend or route name; 'global' for GLOBAL.")
    plugin: str = Field(min_length=1, description="The gateway's own name for the plugin.")
    enabled: bool = Field(description="Whether the plugin is active.")
    request: ShippedRequest | None = Field(
        default=None,
        description=(
            "What of the request each record carries; None: not stated (operator code decides "
            "it, or the adapter does not read it)."
        ),
    )
    source: str = Field(min_length=1, description=_SOURCE_DESCRIPTION)


class HealthCounters(BaseModel):
    """Successes and failures a gateway has observed for one target."""

    model_config = {"frozen": True, "extra": "forbid"}

    successes: int | None = Field(ge=0, description="Successful responses.")
    http_failures: int | None = Field(ge=0, description="HTTP failures.")
    tcp_failures: int | None = Field(ge=0, description="TCP failures.")
    timeouts: int | None = Field(ge=0, description="Timeouts.")


class TargetHealth(BaseModel):
    """
    One target of a backend the gateway routes to, with its live health.

    A target the gateway routes to without checking its health (a Kong Service
    pointing straight at a host, an APISIX upstream without `checks`) is
    reported too, its state UNKNOWN.
    """

    model_config = {"frozen": True, "extra": "forbid"}

    backend: str = Field(min_length=1, description="Backend name.")
    target: str = Field(min_length=1, description="Target address, e.g. 'forgejo:3000'.")
    resolved: tuple[str, ...] = Field(
        default=(),
        description=(
            "The addresses the gateway states it resolved the target to, 'ip:port' ('[ip]:port' "
            "for IPv6), when it gives them apart from the target (Kong); empty otherwise."
        ),
    )
    state: TargetState = Field(description="Current state.")
    counters: HealthCounters | None = Field(
        description="Observed counters, when the gateway gives them."
    )
