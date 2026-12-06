"""
src/core/context.py

Execution contexts for the APIGuard Assurance tool.

Two objects serve as the coordination axes for the entire assessment:

    TargetContext -- Immutable knowledge about the target API.
                     Created once during bootstrap from ToolConfig and AttackSurface.
                     Frozen: a test reading TargetContext has an absolute guarantee
                     that the data is identical to what every other test saw.
                     Answers the question: "What is the target?"

    TestContext   -- Mutable state accumulated during assessment execution.
                     Created empty at bootstrap and populated by tests as they run.
                     Holds JWT tokens acquired by authentication tests and the
                     registry of resources created during the assessment that must
                     be cleaned up during Phase 6 (Teardown).
                     Answers the question: "What have I discovered or done so far?"

The separation between these two contexts is the architectural guarantee that
a test cannot accidentally corrupt the base information read by all other tests
(TargetContext is frozen) while still being able to share discovered state with
dependent tests (TestContext is mutable via explicit typed interfaces).

OpenAPI spec source in TargetContext
-------------------------------------
TargetContext mirrors the URL-vs-path duality of SpecificationConfig (config.yaml specification):

    openapi_spec_url  -- set when the spec was fetched over HTTP/HTTPS.
    openapi_spec_path -- set when the spec was read from a local filesystem path.

Exactly one is non-None at runtime, enforced by the model_validator
enforce_exactly_one_openapi_source. The helper method get_openapi_source()
returns the canonical string representation (URL string or resolved absolute
path string) for use in display, logging, and the shadow-API exclusion set.

Dependency rule: this module imports only from pydantic, stdlib, structlog, and
src.core.models. It must never import from config/, discovery/, tests/, or
report/ to avoid circular dependencies.
"""

from __future__ import annotations

import ssl
from collections.abc import Mapping
from pathlib import Path

import structlog
from pydantic import AnyHttpUrl, BaseModel, Field, PrivateAttr, computed_field, model_validator

from src.core.auth_placement import CredentialPlacement
from src.core.gateway.base import BaseGatewayAdapter
from src.core.models import (
    AttackSurface,
    EvidenceRecord,
    LeftOnTarget,
    ResourceConfig,
    RuntimeCredentials,
)
from src.core.models.external_tools import ExternalToolsConfig
from src.core.redaction import MIN_SECRET_LENGTH, SecretRegistry
from src.core.references import ReferenceResponses

log: structlog.BoundLogger = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Token role names used as keys in TestContext._tokens.
# Defined as constants to avoid magic strings scattered across test files.
ROLE_ADMIN: str = "admin"
ROLE_USER_A: str = "user_a"
ROLE_USER_B: str = "user_b"


# ---------------------------------------------------------------------------
# TargetContext -- immutable knowledge about the target API
# ---------------------------------------------------------------------------


class TargetContext(BaseModel):
    """
    Immutable snapshot of all statically-known information about the target API.

    TargetContext is constructed once by engine.py during Phase 3 (Context
    Construction) and passed unchanged to every BaseTest.execute() call for
    the entire duration of the pipeline. The frozen configuration enforces
    this immutability at the type level: any attempt to set an attribute after
    construction raises a ValidationError.

    OpenAPI spec source
    -------------------
    openapi_spec_url and openapi_spec_path are mutually exclusive. The
    model_validator enforce_exactly_one_openapi_source ensures exactly one is
    set, mirroring the constraint in SpecificationConfig. Use get_openapi_source() in
    all consuming code instead of accessing either field directly.

    The admin_api_available computed field centralises the check for WHITE_BOX
    test eligibility. A test that checks target.admin_api_available instead of
    target.admin_api_url is not None is more readable and semantically precise:
    it expresses capability, not implementation detail.
    """

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    base_url: AnyHttpUrl = Field(
        description=(
            "Base URL of the target API as exposed through the gateway proxy. "
            "All test HTTP requests are constructed relative to this URL. "
            "Example: http://localhost:8000."
        )
    )
    openapi_spec_url: AnyHttpUrl | None = Field(
        default=None,
        description=(
            "URL from which the OpenAPI specification was fetched. "
            "Mutually exclusive with openapi_spec_path: exactly one must be set. "
            "Stored for traceability in the HTML report and evidence.json metadata. "
            "Example: https://localhost:8443/swagger.v1.json"
        ),
    )
    openapi_spec_path: Path | None = Field(
        default=None,
        description=(
            "Absolute filesystem path to the locally stored OpenAPI specification. "
            "Mutually exclusive with openapi_spec_url: exactly one must be set. "
            "Always stored as an absolute path (engine.py calls Path.resolve() "
            "before constructing TargetContext) so that the value is unambiguous "
            "regardless of the process working directory at display time. "
            "Example: /home/user/apiguard/specs/forgejo-swagger.v1.json"
        ),
    )
    admin_api_url: AnyHttpUrl | None = Field(
        default=None,
        description=(
            "URL of the gateway Admin API, required by the tests that read the gateway "
            "configuration. If None, those tests (Need.GATEWAY) are recorded as SKIP by "
            "the engine. "
            "Example: https://localhost:8444"
        ),
    )
    attack_surface: AttackSurface | None = Field(
        default=None,
        description=(
            "AttackSurface instance built by discovery/surface.py from the "
            "dereferenced OpenAPI spec. None only during the brief window "
            "between TargetContext construction and the completion of Phase 2. "
            "Every test that calls execute() is guaranteed to receive a "
            "TargetContext where attack_surface is fully populated."
        ),
    )
    credentials: RuntimeCredentials = Field(
        default_factory=RuntimeCredentials,
        description=(
            "Immutable credentials for GREY_BOX (P1/P2) test execution. "
            "SECURITY: this field must never appear in log output."
        ),
    )
    resources: dict[str, ResourceConfig] = Field(
        default_factory=dict,
        description=(
            "Prepared resources of config.yaml (resources:), by name: what a test or the "
            "login method creates on the target and deletes at teardown "
            "(src/tests/helpers/resources.py)."
        ),
    )
    credential_placement: CredentialPlacement | None = Field(
        default=None,
        description=(
            "Where and how credentials are sent (src/core/auth_placement.py), resolved "
            "by the engine after Phase 2 from credentials and the declared security "
            "schemes. None when no credentials are configured."
        ),
    )
    test_params: Mapping[str, BaseModel] = Field(
        default_factory=dict,
        description=(
            "Every test's parameters by test ID: the instance of the model its class names "
            "(BaseTest[Test21Params]), validated once from tests.domain_<D>.test_<D>_<N> "
            "(src/config/tests_section.py). Tests read their own with self.params(target). "
            "Never log this field."
        ),
    )
    tls_ca_bundle: Path | None = Field(
        default=None,
        description=(
            "Path of target.tls.ca_bundle, when set: the authority the external TLS tools "
            "(testssl.sh --add-ca) trust in addition to theirs, and "
            "the report states it (design-decisions D2)."
        ),
    )
    path_seed: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Operator-supplied mapping of OpenAPI path parameter names to real resource "
            "identifiers on the target deployment.  Populated from config.target.path_seed "
            "during Phase 3 (Context Construction) and consumed by test implementations "
            "via src.tests.helpers.path_resolver.resolve_path_with_seed(). "
            "An empty dict (default) causes all path parameters to be substituted with "
            "the test-specific fallback placeholder, preserving pre-seed behaviour. "
            "SECURITY: this field must never appear in log output, as values may contain "
            "real usernames or resource identifiers that could reveal target topology."
        ),
    )
    tls_context: ssl.SSLContext = Field(
        description=(
            "TLS context of the connection to base_url, built at startup from target.tls "
            "(src/core/tls.py): the run's SecurityClient is built with it. No test opens a "
            "connection of its own."
        ),
    )

    # --- External tool configuration on TargetContext ---
    # ExternalToolsConfig is placed on TargetContext so that every ExternalToolTest
    # subclass can read timeout_seconds and extra_flags from a single, semantically
    # correct location:
    #
    #     target.external_tools.testssl.timeout_seconds
    #     target.external_tools.nuclei.timeout_seconds
    #     target.external_tools.ffuf.timeout_seconds
    #
    # Before this field existed, ext_test_1_5_tls_analysis.py read its timeout
    # from the test parameters of 1.5 (testssl_timeout_seconds) -- a residual
    # field left over from when testssl was part of the native test.  That worked
    # for testssl only because the field already existed; for any new tool
    # (nuclei, ffuf) no equivalent field existed in the test parameters, forcing
    # developers to add tool-specific fields in semantically wrong domain configs.
    # This field makes the pattern uniform for all current and future tools.
    #
    # TargetContext is frozen (model_config = {"frozen": True}), so ExternalToolsConfig
    # is guaranteed immutable after construction -- consistent with TargetContext's
    # role as the single source of immutable facts about the target and its assessment
    # configuration.
    external_tools: ExternalToolsConfig = Field(
        default_factory=ExternalToolsConfig,
        description=(
            "Immutable configuration for external tool connectors "
            "(testssl.sh, ffuf, nuclei).  Populated from config.external_tools "
            "during Phase 3 (Context Construction).  "
            "ExternalToolTest subclasses read timeout_seconds and extra_flags "
            "from this field via target.external_tools.<tool>.timeout_seconds. "
            "NEVER read this field in native BaseTest subclasses: they use "
            "SecurityClient and have no external binary to configure."
        ),
    )
    gateway: BaseGatewayAdapter | None = Field(
        default=None,
        exclude=True,
        description=(
            "Instantiated gateway adapter for WHITE_BOX configuration audit tests. "
            "None when the gateway section is not set in config.yaml. "
            "Populated by engine.py Phase 3 from gateway.adapter and gateway.admin. "
            "WHITE_BOX tests guard with 'if target.gateway is None: return SKIP'. "
            "Tests read neutral concepts through it, e.g. target.gateway.backend_timeouts(). "
            "Excluded from model serialisation (not JSON-serialisable)."
        ),
    )

    @model_validator(mode="after")
    def enforce_exactly_one_openapi_source(self) -> TargetContext:
        """
        Enforce the mutual exclusion invariant between openapi_spec_url and
        openapi_spec_path, mirroring the constraint in SpecificationConfig.

        This validator is a safety net: engine.py Phase 3 builds TargetContext
        from a SpecificationConfig that already passed its own validator. The redundant
        check here guarantees the invariant even if TargetContext is constructed
        directly in tests or other code paths that bypass SpecificationConfig.
        """
        url_set = self.openapi_spec_url is not None
        path_set = self.openapi_spec_path is not None

        if url_set and path_set:
            raise ValueError(
                "Exactly one of 'openapi_spec_url' and 'openapi_spec_path' must be "
                "set on TargetContext, not both."
            )
        if not url_set and not path_set:
            raise ValueError(
                "One of 'openapi_spec_url' or 'openapi_spec_path' must be set on TargetContext."
            )
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def admin_api_available(self) -> bool:
        """
        True if a gateway adapter is configured and ready.

        WHITE_BOX tests check this property before attempting any Admin API
        call. A False value causes the test to return SKIP immediately,
        which is semantically correct: the capability is absent, not broken.

        Equivalent to ``target.gateway is not None``.  Tests should prefer
        the direct check ``target.gateway is None`` for explicit gating and
        use this property only where a boolean flag is convenient (e.g. logging).
        """
        return self.gateway is not None

    def get_openapi_source(self) -> str:
        """
        Return the canonical string representation of the OpenAPI spec source.

        This is the single access point for the spec source across all consuming
        code. It mirrors SpecificationConfig.get_source() so that code which
        holds a TargetContext (e.g., test implementations, e2e fixtures) does
        not need to distinguish between the two source types.

        For URL sources   -- returns the URL string (str(AnyHttpUrl)).
        For path sources  -- returns the absolute filesystem path string.
                             The path is stored as absolute on construction
                             (engine.py calls Path.resolve()), so no further
                             resolution is needed here.

        Returns:
            str: Either the HTTP URL string or the absolute filesystem path
                 string. Both are valid inputs to discovery/openapi.py's
                 load_openapi_spec() function.

        Raises:
            RuntimeError: If neither field is set, which is unreachable because
                          enforce_exactly_one_openapi_source catches it at
                          construction time.
        """
        if self.openapi_spec_url is not None:
            return str(self.openapi_spec_url)
        if self.openapi_spec_path is not None:
            return str(self.openapi_spec_path)
        # Unreachable: the model_validator guarantees exactly one is set.
        raise RuntimeError(
            "TargetContext.get_openapi_source() called but neither "
            "openapi_spec_url nor openapi_spec_path is set. "
            "This state should have been caught by enforce_exactly_one_openapi_source."
        )

    @property
    def is_local_spec(self) -> bool:
        """
        True if the OpenAPI specification was sourced from a local filesystem path.

        Convenience property for logging and display code that needs to
        distinguish between a network-fetched and a locally-read spec without
        checking which field is non-None.
        """
        return self.openapi_spec_path is not None

    def endpoint_base_url(self) -> str:
        """
        Return base_url as a plain string suitable for URL construction.

        Pydantic v2's AnyHttpUrl is a Url object, not a str. Tests must use
        this method when building request URLs via string concatenation or
        f-strings to avoid double-slash artifacts:

            url = f"{target.endpoint_base_url()}/api/v1/users/me"

        Returns:
            str: The base URL without trailing slash.
        """
        return str(self.base_url).rstrip("/")

    def admin_endpoint_base_url(self) -> str | None:
        """
        Return admin_api_url as a plain string, or None if not configured.

        WHITE_BOX tests use this method to construct Admin API request URLs.
        Returns None rather than raising so that callers can guard with a
        simple None check instead of catching an exception.

        Returns:
            str: The admin API base URL without trailing slash, or None.
        """
        if self.admin_api_url is None:
            return None
        return str(self.admin_api_url).rstrip("/")


# ---------------------------------------------------------------------------
# TestContext -- mutable state accumulated during assessment
# ---------------------------------------------------------------------------


class LoginArtefact(BaseModel):
    """
    What a login returned for a role, kept for the tests that judge it.

    Filled by the login helper (tests/helpers/auth_login.py) when it obtains a
    role's credential through a login resource: the record of the login
    request and its response (every Set-Cookie, the body where a JWT is), so
    that a test judging cookies (1.6), a token's validity (1.2) or expiry (1.3)
    reads the real login answer. The credential itself is not repeated here:
    it is the role's token (TestContext.get_token). A test whose finding
    rests on the login pins the record (EvidenceStore.pin_evidence) and points
    to its record_id. Credential methods without a login (basic, static_token)
    have none.
    """

    model_config = {"frozen": True}

    role: str = Field(description="The role (ROLE_* constant).")
    resource: str = Field(description="The login resource of the configuration.")
    record: EvidenceRecord = Field(description="The login request and its response.")


class TestContext(BaseModel):
    """
    Mutable state container for data discovered or produced during execution.

    TestContext is created empty at bootstrap (Phase 3) and lives for the
    entire duration of the pipeline. It accumulates three categories of state:

    1. JWT tokens acquired by authentication tests (Domain 1).
       These tokens are consumed by subsequent Domain 2, 3, 4, 5, 6, 7 tests
       that require an authenticated context. The token store uses role-based
       keys (ROLE_ADMIN, ROLE_USER_A, ROLE_USER_B) rather than test IDs,
       because multiple tests may consume the same token.

    2. Resources created during test execution (e.g., POST /api/v1/repos).
       Each resource is registered with its cleanup endpoint at creation time.
       The engine drains this registry during Phase 6 (Teardown) in LIFO order.

    3. Arbitrary shared data produced by a test for consumption by its
       dependents. This is a typed escape hatch for data that does not fit
       the token or resource categories: resource IDs, discovered algorithm
       lists, configuration values observed during execution. The key naming
       convention is "{test_id}.{data_name}" (e.g. "2.1.owner_repo_full_name")
       to make the producing test explicit and avoid naming collisions.

    4. What a test created or changed on the target and does not remove
       (rule 7): generic entries (test, what, why) that the test's result names
       in one note. The registry knows nothing of the tests.

    It also holds the run's reference responses (src/core/references.py):
    the calibration points and positive controls, attached once by the engine
    and reached through the ``references`` property, in a place of their own
    rather than in the shared data.

    All these are stored in PrivateAttr fields, which Pydantic v2 excludes
    from serialization, validation, and the public model interface. Tests
    interact exclusively through the typed methods below.
    """

    __test__ = False

    _tokens: dict[str, str] = PrivateAttr(default_factory=dict)
    _resources: list[tuple[str, str, dict[str, str]]] = PrivateAttr(default_factory=list)
    _shared_data: dict[str, object] = PrivateAttr(default_factory=dict)
    _secrets: SecretRegistry = PrivateAttr(default_factory=SecretRegistry)
    _references: ReferenceResponses | None = PrivateAttr(default=None)
    _login_artefacts: dict[str, LoginArtefact] = PrivateAttr(default_factory=dict)
    _left_on_target: list[LeftOnTarget] = PrivateAttr(default_factory=list)
    # The tests that registered each teardown request, by (method, path), in
    # the order registered: two resources may share a delete request (one with
    # no value of its own in the delete path).
    _teardown_tests: dict[tuple[str, str], list[str]] = PrivateAttr(default_factory=dict)

    # ------------------------------------------------------------------
    # Login artefacts (what a login returned, per role)
    # ------------------------------------------------------------------

    def set_login_artefact(self, artefact: LoginArtefact) -> None:
        """
        Keep what a login returned for a role (the login helper calls it).

        Args:
            artefact: The LoginArtefact; a later login of the same role replaces it.
        """
        self._login_artefacts[artefact.role] = artefact

    def login_artefact(self, role: str) -> LoginArtefact | None:
        """
        What the login of a role returned.

        Args:
            role: A ROLE_* constant.

        Returns:
            The LoginArtefact, or None when the role's credential did not come
            from a login (or was not obtained yet).
        """
        return self._login_artefacts.get(role)

    # ------------------------------------------------------------------
    # Reference responses (calibration and positive control)
    # ------------------------------------------------------------------

    def attach_references(self, references: ReferenceResponses) -> None:
        """
        Attach the run's reference responses; called once by the engine (Phase 3).

        Args:
            references: The ReferenceResponses of the run.

        Raises:
            RuntimeError: If references are already attached (a programming error).
        """
        if self._references is not None:
            raise RuntimeError("the reference responses of this run are already attached")
        self._references = references

    @property
    def references(self) -> ReferenceResponses:
        """
        The run's reference responses (calibration points, positive controls).

        Raises:
            RuntimeError: If the engine did not attach them (a programming error).
        """
        if self._references is None:
            raise RuntimeError("no reference responses attached to this run's TestContext")
        return self._references

    # ------------------------------------------------------------------
    # Secret interface (redaction in evidence and reports)
    # ------------------------------------------------------------------

    @property
    def secrets(self) -> SecretRegistry:
        """The secrets known during this run (shared with SecurityClient)."""
        return self._secrets

    def register_secret(self, value: str, label: str) -> None:
        """
        Register a secret created or received by a test, so that it is redacted.

        Tokens stored with set_token() are registered automatically. Register
        here any other secret: a token created by the test, a generated
        webhook secret, a Basic Authorization value.

        Args:
            value: The secret as it appears in requests and responses.
            label: What it is, shown in its place, e.g. "user_a token" or
                   "credential from resource 'forgejo-token'".
        """
        if not self._secrets.register(value, label):
            # Too short to redact safely: it may appear in the outputs. Named by
            # its label only, never the value.
            log.warning("secret_too_short_not_redacted", label=label, min_length=MIN_SECRET_LENGTH)

    def declare_public_value(self, value: str) -> None:
        """
        Declare an Authorization value the test sends on purpose and that is not a secret.

        It is kept in clear in the evidence (prefixed "[public probe] ") instead
        of being redacted, so the evidence shows which probe was sent. Only for
        fixed probe values written in the test code (e.g. a malformed token).

        Args:
            value: The exact header value.
        """
        self._secrets.declare_public(value)

    # ------------------------------------------------------------------
    # Token interface
    # ------------------------------------------------------------------

    def set_token(self, role: str, token: str) -> None:
        """
        Store the credential of a role, registered as a secret.

        Called by the authentication methods (src/tests/helpers/auth*.py).
        Overwrites any previously stored credential for the same role.

        The value is stored without any prefix. Tests never build an
        Authorization header themselves: auth.auth_parts(target, context, role)
        returns the request parts as the run's credential placement says.

        Args:
            role: Role identifier. Use ROLE_* constants from this module.
            token: The credential (a token, or base64 'user:password' for HTTP
                   Basic). Must not be empty.

        Raises:
            ValueError: If role or token is empty after stripping whitespace.
        """
        role_stripped = role.strip()
        token_stripped = token.strip()

        if not role_stripped:
            raise ValueError("Token role must not be empty or whitespace-only.")
        if not token_stripped:
            raise ValueError(
                f"Token value for role '{role_stripped}' must not be empty. "
                "Storing an empty token would cause subsequent tests to send "
                "invalid Authorization headers silently."
            )

        self._tokens[role_stripped] = token_stripped
        self._secrets.register(token_stripped, f"{role_stripped} token")
        log.debug("token_stored", role=role_stripped, token_preview="[REDACTED]")  # noqa: S106

    def get_token(self, role: str) -> str | None:
        """
        Retrieve the JWT token stored for the given role.

        Returns None if no token has been stored for the role. This is the
        expected condition when a prerequisite test has not run or has returned
        SKIP/ERROR. Callers must handle the None case explicitly and return
        a TestResult(status=SKIP) with a descriptive skip_reason.

        Args:
            role: Role identifier matching the key used in set_token().

        Returns:
            Raw JWT token string, or None if not present.
        """
        return self._tokens.get(role.strip())

    def has_token(self, role: str) -> bool:
        """
        Check whether a token is available for the given role.

        Args:
            role: Role identifier to check.

        Returns:
            True if a non-empty token is stored for this role.
        """
        return role.strip() in self._tokens

    def stored_roles(self) -> list[str]:
        """
        Return the list of role names for which tokens are currently stored.

        Used by the engine and report builder for diagnostic logging.
        Does not expose token values.

        Returns:
            List of role name strings in insertion order.
        """
        return list(self._tokens.keys())

    # ------------------------------------------------------------------
    # Teardown resource interface
    # ------------------------------------------------------------------

    def register_resource_for_teardown(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        test_id: str | None = None,
    ) -> None:
        """
        Register a resource for cleanup during Phase 6 (Teardown).

        Must be called immediately after successfully creating a persistent
        resource. Registration must happen before any subsequent assertions
        in the same test, so that cleanup is guaranteed even if a later
        assertion raises an exception that causes execute() to return ERROR.

        The optional headers parameter carries the authentication of the
        delete request: the credential of the role that created the resource,
        or HTTP Basic with its account (src/tests/helpers/resources.py).

        Args:
            method:  HTTP method for the cleanup request, uppercase.
                     Typically 'DELETE'. Stored uppercase regardless of input.
            path:    Absolute API path including the resource ID.
                     Example: '/api/v1/repos/user-a/test-repo-1234'.
                     Must start with '/'.
            headers: Optional HTTP headers to include in the cleanup request.
            test_id: The test that created the resource, named when its delete
                     fails at teardown (teardown_test_ids); None when not known.

        Raises:
            ValueError: If method or path is empty, or path does not start
                        with '/'.
        """
        method_upper = method.strip().upper()
        path_stripped = path.strip()

        if not method_upper:
            raise ValueError("Teardown method must not be empty.")
        if not path_stripped:
            raise ValueError("Teardown resource path must not be empty.")
        if not path_stripped.startswith("/"):
            raise ValueError(f"Teardown resource path must start with '/'. Got: '{path_stripped}'.")

        self._resources.append((method_upper, path_stripped, headers or {}))
        if test_id is not None:
            self._teardown_tests.setdefault((method_upper, path_stripped), []).append(test_id)
        log.debug(
            "resource_registered_for_teardown",
            method=method_upper,
            path=path_stripped,
            has_auth_headers=bool(headers),
            total_registered=len(self._resources),
        )

    def drain_resources(self) -> list[tuple[str, str, dict[str, str]]]:
        """
        Return all registered resources in LIFO order and clear the registry.

        Called once by the engine at the start of Phase 6 (Teardown).
        LIFO ordering ensures that resources with implicit creation dependencies
        are deleted in the correct reverse order.

        Returns:
            List of (method, path, headers) tuples in LIFO order.
            headers is an empty dict when no explicit headers were registered.
            Empty list if no resources were registered.
        """
        if not self._resources:
            log.debug("teardown_drain_called_with_empty_registry")
            return []

        lifo_ordered = list(reversed(self._resources))
        resource_count = len(lifo_ordered)
        self._resources.clear()

        log.info(
            "teardown_registry_drained",
            resource_count=resource_count,
            order="LIFO",
        )
        return lifo_ordered

    def teardown_test_ids(self, method: str, path: str) -> list[str]:
        """
        The tests that registered a teardown request (register_resource_for_teardown).

        Args:
            method: The request's method, as drain_resources returns it.
            path:   The request's path, as drain_resources returns it.

        Returns:
            Their IDs in the order registered (each once); empty when none was given.
        """
        return list(dict.fromkeys(self._teardown_tests.get((method, path), [])))

    # ------------------------------------------------------------------
    # Left on the target (rule 7)
    # ------------------------------------------------------------------

    def register_left_on_target(self, entry: LeftOnTarget) -> None:
        """
        Record something created or changed on the target that is not removed.

        Called by the helper that creates prepared resources (a resource with
        no delete request) and by a test for what its own requests leave (an
        accepted write it does not undo). The test's result names its entries
        in one note (take_left_on_target).

        What and why pass through the run's secret redaction here, as the
        evidence and the report do: a token in a query parameter of a path is
        never kept in clear (the report is redacted again when written, for a
        secret learned later).

        Args:
            entry: What stays, why, and the test that created it.
        """
        redact = self._secrets.redact
        self._left_on_target.append(
            entry.model_copy(update={"what": redact(entry.what), "why": redact(entry.why)})
        )
        # `what` may hold values read from the target: the log keeps the test and the count.
        log.info(
            "left_on_target_registered",
            test_id=entry.test_id,
            total_registered=len(self._left_on_target),
        )

    def take_left_on_target(self, test_id: str) -> list[LeftOnTarget]:
        """
        The entries of one test, in the order registered, removed from the registry.

        Taken once, when the test's result is built, so that each entry is named
        in one note only.

        Args:
            test_id: The test's ID.

        Returns:
            Its entries; empty when it left nothing.
        """
        mine = [e for e in self._left_on_target if e.test_id == test_id]
        self._left_on_target = [e for e in self._left_on_target if e.test_id != test_id]
        return mine

    def take_all_left_on_target(self) -> list[LeftOnTarget]:
        """
        Every entry no test took (one registered outside a test: a login), removed.

        Called once by the engine after teardown, for the report's run-level list.

        Returns:
            The entries in the order registered; empty when none is left.
        """
        rest = list(self._left_on_target)
        self._left_on_target.clear()
        return rest

    def registered_resource_count(self) -> int:
        """
        Return the number of resources currently pending teardown.

        Returns:
            int: Count of pending teardown registrations.
        """
        return len(self._resources)

    # ------------------------------------------------------------------
    # Shared data interface
    # ------------------------------------------------------------------

    def set_shared(self, key: str, value: object) -> None:
        """
        Store arbitrary data produced by a test for consumption by dependents.

        This is the third category of TestContext state, complementing the
        token store and the teardown registry. It exists for data that does
        not fit either of those categories: resource IDs discovered during
        setup, configuration values observed at runtime, algorithm lists
        extracted from API responses, and similar cross-test payloads.

        Key naming convention: "{test_id}.{data_name}"
        Examples:
            "2.1.owner_repo_full_name"   -- full_name of the repo created by test 2.1
            "1.2.supported_algorithms"   -- JWT algorithms accepted by the target

        Rationale for the convention: making the producing test explicit in the
        key name eliminates naming collisions between tests that write different
        values for semantically similar concepts, and makes the data flow
        readable without tracing execution.

        Overwrites silently if the key already exists. This is intentional:
        a re-run of a test within the same session (e.g. after a transient
        ERROR) must be able to update the shared value without raising.

        Type safety note: the value is stored as object (Any equivalent) because
        Python generics cannot enforce the type of retrieved values at call sites
        without complicating the interface. The consuming test is responsible
        for knowing the expected type -- document it in the producing test's
        docstring and in the key name itself.

        Args:
            key:   Namespaced key following the "{test_id}.{data_name}" convention.
                   Must not be empty.
            value: Arbitrary value to store. Not validated or serialized.

        Raises:
            ValueError: If key is empty or whitespace-only.
        """
        key_stripped = key.strip()
        if not key_stripped:
            raise ValueError("Shared data key must not be empty or whitespace-only.")

        self._shared_data[key_stripped] = value
        log.debug("shared_data_written", key=key_stripped)

    def get_shared(self, key: str, default: object = None) -> object:
        """
        Retrieve data written by a prerequisite test.

        Returns the stored value if the key exists, or default (None unless
        specified) if the key is absent. This mirrors the contract of
        get_token(): callers that depend on this data must check the return
        value and return TestResult(SKIP) if None, because the absence of the
        key means the prerequisite test did not run, ran with SKIP, or ran
        with ERROR and did not produce the expected value.

        Usage pattern in a consuming test:
            resource_id = context.get_shared("2.1.owner_repo_full_name")
            if resource_id is None:
                return TestResult(
                    test_id=self.test_id,
                    status=TestStatus.SKIP,
                    message="Skipped: shared key '2.1.owner_repo_full_name' not found. "
                            "Test 2.1 may not have run or may have returned SKIP/ERROR.",
                )

        Args:
            key:     Key to look up. Whitespace is stripped before lookup.
            default: Value to return if key is absent. Defaults to None.

        Returns:
            The stored value, or default if the key is not present.
        """
        return self._shared_data.get(key.strip(), default)

    def has_shared(self, key: str) -> bool:
        """
        Return True if the given key has been written to the shared data store.

        Prefer this over comparing get_shared() to None when the stored value
        itself could legitimately be None -- has_shared() distinguishes between
        "key exists with value None" and "key does not exist".

        Args:
            key: Key to check. Whitespace is stripped before lookup.

        Returns:
            bool: True if the key is present, False otherwise.
        """
        return key.strip() in self._shared_data

    def shared_keys(self) -> list[str]:
        """
        Return the list of keys currently stored in the shared data store.

        Used for diagnostic logging and debugging. Does not expose values.

        Returns:
            List of key strings in insertion order.
        """
        return list(self._shared_data.keys())
