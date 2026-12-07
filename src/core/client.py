"""
src/core/client.py

SecurityClient: centralized HTTP client for all assessment traffic.

Every HTTP request performed during the assessment passes through this class.
No test module, discovery module, or any other src/ module is permitted to
import httpx directly. This single-point-of-entry design enables:

    - Uniform timeout enforcement on every request.
    - Centralized retry logic with exponential backoff (tenacity).
    - Consistent EvidenceRecord construction for every transaction.
    - Guaranteed non-following of HTTP redirects (a redirect is security
      information, not a transport inconvenience to hide from the test).
    - A path sent as the test wrote it. httpx rewrites two spellings before
      sending them: it removes dot segments ("/./", "/../", RFC 3986 section
      5.2.4) and reads a leading "//" as an authority (RFC 3986 section 4.2),
      dropping it from the path; test 1.1 asks precisely whether a target
      serves those spellings. Such a path travels to the transport as a
      request extension (_PATH_AS_WRITTEN), and the transport sends it as the
      request target (_PathAsWrittenTransport); the Host header and the query
      are those httpx built, and the record shows what was sent. A request through a proxy taken
      from the environment uses httpx's own transport and its rewriting.

The client does NOT:
    - Interpret HTTP status codes (the test's responsibility).
    - Add authentication headers (the test's responsibility).
    - Write to EvidenceStore (the test's responsibility, using the returned record).
    - Follow redirects (disabled unconditionally).

Return contract:
    Every successful call to request() returns a tuple:
        (httpx.Response, EvidenceRecord)
    The test uses the Response for its oracle logic and decides independently
    whether to pass the EvidenceRecord to store.add_fail_evidence() or
    store.pin_evidence().

    On non-recoverable transport failure, SecurityClientError is raised,
    carrying the request as sent (exc.record). The test decides: a judged
    request whose transport failed is NOT_VERIFIABLE (rule 4); a failure that
    stops the test is caught in execute() and returned as ERROR.

Dependency rule: this module imports from stdlib, httpx, tenacity, structlog,
and src.core only. It must never import from tests/, config/, discovery/, or
report/.
"""

from __future__ import annotations

import http.cookiejar
import json
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from types import TracebackType
from typing import Any

import httpx
import structlog
from tenacity import (
    RetryError,
    Retrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential_jitter,
)

from src.core.exceptions import SecurityClientError
from src.core.models import EvidenceRecord, TransportError
from src.core.redaction import SET_COOKIE_HEADER, SecretRegistry
from src.core.tls import TARGET_TLS, build_ssl_context, certificate_failure

log: structlog.BoundLogger = structlog.get_logger(__name__)


class _KeepNoCookie(http.cookiejar.DefaultCookiePolicy):
    """A cookie policy that stores no cookie: the client's jar stays empty."""

    def set_ok(self, cookie: http.cookiejar.Cookie, request: urllib.request.Request) -> bool:
        """
        Refuse every cookie a response sets (the jar replays nothing).

        Args:
            cookie:  The cookie a response set.
            request: The request it answered.

        Returns:
            Always False.
        """
        del cookie, request
        return False


# An origin a test may ask instead of the target's base_url: scheme, host and
# optional port, with no path (SecurityClient.request's origin).
_ORIGIN_PATTERN: re.Pattern[str] = re.compile(r"^https?://[^/\s?#]+$")

# The request extension carrying a path to send as written (module docstring).
_PATH_AS_WRITTEN: str = "apiguard_path_as_written"
# A path httpx would rewrite: a leading "//", or a dot segment ("/." or "/.."
# followed by "/" or the end of the path).
_REWRITTEN_PATH: re.Pattern[str] = re.compile(r"^//|/\.\.?(?:/|$)")
# The characters of a path left as they are when it is percent-encoded: the
# separators and sub-delimiters of RFC 3986 section 3.3, and "%" so that an
# escape the test wrote stays one.
_PATH_SAFE_CHARACTERS: str = "/:@!$&'()*+,;=%"


class _PathAsWritten(httpx.URL):
    """An httpx URL whose request target is a path as the test wrote it."""

    def __init__(self, url: httpx.URL, path: bytes) -> None:
        """
        Keep the URL httpx built, with the path to send instead of its own.

        Args:
            url:  The URL of the request (scheme, host, port and query are kept).
            path: The path to send, percent-encoded.
        """
        super().__init__(url)
        self._written_path = path

    @property
    def raw_path(self) -> bytes:
        """The request target: the path as written, then the query httpx built."""
        query = self.query
        return self._written_path + (b"?" + query if query else b"")


class _PathAsWrittenTransport(httpx.HTTPTransport):
    """httpx's transport, sending the path of _PATH_AS_WRITTEN as the request target."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """
        Send a request, its target replaced when the client asked for a path as written.

        Args:
            request: The request httpx built.

        Returns:
            The response of httpx's own transport.
        """
        written = request.extensions.get(_PATH_AS_WRITTEN)
        if isinstance(written, bytes):
            request.url = _PathAsWritten(request.url, written)
        return super().handle_request(request)


def _path_as_written(path: str, base_path: str) -> bytes | None:
    """
    The request target of a path httpx would rewrite, or None for any other path.

    Args:
        path:      The path the test asked for (a query, if any, is left to httpx).
        base_path: The path of the base URL the request goes to ("" for an origin).

    Returns:
        The base path and the path, percent-encoded as httpx encodes one, when
        httpx would rewrite the path; None otherwise.
    """
    written = path.split("?", 1)[0]
    if not _REWRITTEN_PATH.search(written):
        return None
    return urllib.parse.quote(base_path + written, safe=_PATH_SAFE_CHARACTERS).encode("ascii")


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Default timeout values in seconds, applied to every request unless overridden.
# These defaults satisfy the guarantee 4.2 oracle:
#   connect_timeout <= 5s, read_timeout <= 30s.
DEFAULT_CONNECT_TIMEOUT_SECONDS: float = 5.0
DEFAULT_READ_TIMEOUT_SECONDS: float = 30.0
DEFAULT_WRITE_TIMEOUT_SECONDS: float = 10.0
DEFAULT_POOL_TIMEOUT_SECONDS: float = 5.0

# Retry policy defaults.
# Retry only on transport-layer errors, never on valid HTTP responses.
# Max 3 attempts = 1 initial + 2 retries.
DEFAULT_MAX_RETRY_ATTEMPTS: int = 3
DEFAULT_RETRY_WAIT_MIN_SECONDS: float = 0.5
DEFAULT_RETRY_WAIT_MAX_SECONDS: float = 8.0
DEFAULT_RETRY_JITTER_SECONDS: float = 1.0

# Maximum length of response body stored in EvidenceRecord, in characters.
# The authoritative constant is _EVIDENCE_RECORD_BODY_MAX_CHARS in core/models/http.py;
# truncation is enforced by the EvidenceRecord.truncate_response_body field_validator.
# The value is documented here only as a cross-reference for readers of this module.

# How httpx folds a repeated header in its mapping (RFC 9110 section 5.3).
_FOLDED_HEADER_SEPARATOR: str = ", "

# HTTP exceptions that are considered transient and worth retrying.
# These are all transport-layer failures: the server never sent a response.
# httpx.HTTPStatusError (4xx, 5xx) is NOT in this tuple: a 503 is a valid
# response that the test must see, not a transient error to hide.
RETRYABLE_EXCEPTIONS: tuple[type[Exception], ...] = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.ReadTimeout,
    httpx.WriteTimeout,
    httpx.PoolTimeout,
    httpx.RemoteProtocolError,
)

# Configuration path of the API connection's tls block, for messages.


# The transport error of each retryable exception family (TransportError).
_TIMEOUT_EXCEPTIONS: tuple[type[Exception], ...] = (
    httpx.ConnectTimeout,
    httpx.ReadTimeout,
    httpx.WriteTimeout,
    httpx.PoolTimeout,
)


def transport_error_of(exc: BaseException | None) -> TransportError:
    """
    The TransportError of the last exception of a failed request.

    Args:
        exc: The exception of the last attempt (None if tenacity kept none).

    Returns:
        TIMEOUT for a timeout, TLS_ERROR for a certificate or TLS failure,
        CONNECTION_FAILED for a connection that could not be opened,
        PROTOCOL_ERROR otherwise (the server closed or broke the protocol).
    """
    if isinstance(exc, _TIMEOUT_EXCEPTIONS):
        return TransportError.TIMEOUT
    if isinstance(exc, httpx.ConnectError):
        if certificate_failure(exc, TARGET_TLS) is not None:
            return TransportError.TLS_ERROR
        return TransportError.CONNECTION_FAILED
    return TransportError.PROTOCOL_ERROR


# RFC 9110 section 9.2.2: GET, HEAD, PUT, DELETE, OPTIONS and TRACE are
# idempotent, POST and PATCH are not. Sending a non-idempotent request twice
# can apply it twice.
_IDEMPOTENT_METHODS: frozenset[str] = frozenset(
    {"GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"}
)

# The failures that prove the request never reached the application: no
# connection was opened (ConnectError, ConnectTimeout) or none was free in the
# pool (PoolTimeout). A ReadTimeout means it was sent and the answer did not
# come, a WriteTimeout that it was partly sent, a RemoteProtocolError that the
# server broke the exchange after receiving something: in all three the
# request may already have been applied.
_NOT_SENT_EXCEPTIONS: tuple[type[Exception], ...] = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
)

# The other half of RETRYABLE_EXCEPTIONS: the failures after which the request
# may already have been applied. For an idempotent method they are retried and
# a failure ends in a RetryError; for POST and PATCH they are not retried, so
# they leave the retry loop as they are and _send_with_retries() turns them
# into a SecurityClientError of their own.
_MAY_HAVE_BEEN_APPLIED: tuple[type[Exception], ...] = (
    httpx.ReadTimeout,
    httpx.WriteTimeout,
    httpx.RemoteProtocolError,
)


def _is_transient(exc: BaseException) -> bool:
    """A transport failure worth retrying; a TLS failure is not (retrying cannot fix it)."""
    return isinstance(exc, RETRYABLE_EXCEPTIONS) and certificate_failure(exc, TARGET_TLS) is None


def _may_retry(exc: BaseException, method: str) -> bool:
    """
    Whether a failed attempt of this method may be sent again.

    A transport failure is retried, except that a method which is not
    idempotent (POST, PATCH) is retried only when the failure proves the
    request never reached the application. Measured against a server that
    counts what it receives and answers too late: a POST that timed out on
    read was sent three times and applied three times, so a slow create
    endpoint left two objects the tool knew nothing about, with no teardown
    registered for them. An honest ERROR is better than that.

    Args:
        exc:    The exception of the attempt.
        method: The request's method, upper case.

    Returns:
        True when another attempt is allowed.
    """
    if not _is_transient(exc):
        return False
    if method in _IDEMPOTENT_METHODS:
        return True
    return isinstance(exc, _NOT_SENT_EXCEPTIONS)


# ---------------------------------------------------------------------------
# SecurityClient
# ---------------------------------------------------------------------------


class SecurityClient:
    """
    Centralized HTTP client for all assessment HTTP traffic.

    Wraps an httpx.Client with:
        - Configurable timeouts (connect, read, write, pool).
        - Retry logic with exponential backoff and jitter via tenacity.
          Retries only on transport-layer exceptions, never on HTTP responses.
        - Automatic EvidenceRecord construction for every completed transaction.
        - Redirect following disabled unconditionally.

    One SecurityClient instance is created during Phase 3 (Context Construction)
    and shared across all test executions for the entire pipeline run. Tests run
    one after the other, but request() may be called from several threads at
    once (test 7.3): the record counter and the request collector are locked,
    and the cookie jar keeps no cookie, so there is nothing to clear between
    requests.

    The underlying httpx.Client is managed as a context manager. The SecurityClient
    itself exposes __enter__ and __exit__ so that engine.py can use it in a
    'with' block, ensuring the connection pool is properly closed after Phase 6
    regardless of exceptions.

    Usage in engine.py:

        with SecurityClient(connect_timeout=5.0, read_timeout=30.0) as client:
            # Phase 5: pass client to each test.execute()
            result = test.execute(target, context, client, store)
        # httpx connection pool closed here.

    Usage in a BaseTest.execute() implementation:

        parts = auth_parts(target, context, ROLE_USER_A)  # src/tests/helpers/auth.py
        response, record = client.request(
            method="GET",
            path=path,
            test_id=self.test_id,
            headers=dict(parts.headers),
            params=dict(parts.params) or None,
        )
        if response.status_code != 401:
            store.add_fail_evidence(record)
            return TestResult(status=TestStatus.FAIL, ...)
    """

    def __init__(
        self,
        base_url: str,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout: float = DEFAULT_READ_TIMEOUT_SECONDS,
        write_timeout: float = DEFAULT_WRITE_TIMEOUT_SECONDS,
        pool_timeout: float = DEFAULT_POOL_TIMEOUT_SECONDS,
        max_retry_attempts: int = DEFAULT_MAX_RETRY_ATTEMPTS,
        retry_wait_min: float = DEFAULT_RETRY_WAIT_MIN_SECONDS,
        retry_wait_max: float = DEFAULT_RETRY_WAIT_MAX_SECONDS,
        retry_jitter: float = DEFAULT_RETRY_JITTER_SECONDS,
        tls_context: ssl.SSLContext | None = None,
        secrets: SecretRegistry | None = None,
    ) -> None:
        """
        Initialize the SecurityClient with timeout and retry configuration.

        The httpx.Client is NOT created here: it is created in __enter__ so
        that the client can only be used as a context manager, making improper
        usage (forgetting to close the connection pool) a runtime error rather
        than a silent resource leak.

        Args:
            base_url: The base URL prepended to every request path.
                      Typically target.endpoint_base_url() from TargetContext.
                      Must not end with a trailing slash.
            connect_timeout: Seconds to wait for TCP connection establishment.
            read_timeout: Seconds to wait for the server to send a response byte.
            write_timeout: Seconds to wait for the server to accept a request byte.
            pool_timeout: Seconds to wait to acquire a connection from the pool.
            max_retry_attempts: Total number of attempts (initial + retries).
                                Minimum 1 (no retry). Maximum recommended: 5.
            retry_wait_min: Minimum wait in seconds between retry attempts.
            retry_wait_max: Maximum wait in seconds between retry attempts.
            retry_jitter: Random jitter in seconds added to each wait interval.
                          Jitter prevents thundering herd in concurrent scenarios.
            tls_context: The TLS context of the API connection, built from
                        target.tls at startup (src/core/tls.py). None: the
                        default trust (system store plus certifi), verified.
            secrets: Secrets known during the run (TestContext.secrets),
                     redacted in every captured EvidenceRecord. None: only
                     the credential headers are redacted (no registry).
        """
        self._base_url: str = base_url.rstrip("/")
        # The path of the base URL, which comes before every request path.
        self._base_path: str = urllib.parse.urlsplit(self._base_url).path.rstrip("/")
        self._secrets: SecretRegistry = secrets if secrets is not None else SecretRegistry()
        self._timeout: httpx.Timeout = httpx.Timeout(
            connect=connect_timeout,
            read=read_timeout,
            write=write_timeout,
            pool=pool_timeout,
        )
        self._max_retry_attempts: int = max(1, max_retry_attempts)
        self._retry_wait_min: float = retry_wait_min
        self._retry_wait_max: float = retry_wait_max
        self._retry_jitter: float = retry_jitter
        self._tls_context: ssl.SSLContext = (
            tls_context if tls_context is not None else build_ssl_context(None, TARGET_TLS)
        )

        # Sequence counter per test_id, used to generate unique record IDs.
        # Format: {test_id}_{counter:03d} -> "1.2_001", "1.2_002", ...
        # Reset to {} at each pipeline run (client is constructed per run).
        self._sequence_counters: dict[str, int] = {}

        # Test 7.3 sends one burst from several threads through this client: the
        # counter and the collector are read and written under one lock, else two
        # concurrent requests can get the same record ID (measured on the labs:
        # about half the IDs duplicated under frequent thread switches).
        self._lock = threading.Lock()

        # The records built for the test the engine is running, so that the
        # engine can list in its transaction log every request it sent, also
        # those the test did not record itself (collect_requests_of()).
        self._collecting_for: str | None = None
        self._collected: list[EvidenceRecord] = []

        # httpx.Client is None until __enter__ is called.
        self._http_client: httpx.Client | None = None

        log.debug(
            "security_client_initialized",
            base_url=self._base_url,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            max_retry_attempts=self._max_retry_attempts,
        )

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    def __enter__(self) -> SecurityClient:
        """
        Open the underlying httpx.Client and return self.

        redirect following is disabled via follow_redirects=False.
        This is unconditional: a redirect from the server is security-relevant
        information that the test must observe, not a transport detail to hide.

        The TLS context comes from target.tls: certificate verification is on
        unless the configuration says verify: false explicitly.
        """
        self._http_client = httpx.Client(
            base_url=self._base_url,
            timeout=self._timeout,
            follow_redirects=False,
            verify=self._tls_context,
            transport=_PathAsWrittenTransport(verify=self._tls_context),
            # A jar that keeps no cookie, so that no request carries state the
            # calling test did not ask for. httpx keeps a jar per client and
            # replays it on every later request to the host: measured on the
            # reference lab, Forgejo answers a probe with `Set-Cookie:
            # i_like_gitea=...` and from then on the jar travelled with each
            # request, absent from the evidence. A session cookie there would
            # authenticate the probes a test sends *without* a credential (1.1,
            # 1.2, 1.3) and carry one role's session into another's request
            # (2.2). A credential kept in a cookie is sent by the test itself,
            # where the credential placement says (send_as: in cookie), never
            # through the jar, so nothing needs it; test 1.6 judges the Set-Cookie of the response,
            # which is recorded as evidence and not touched by this. Refusing
            # every cookie at the jar replaces clearing it after each request,
            # which raced between the threads of test 7.3.
            cookies=http.cookiejar.CookieJar(policy=_KeepNoCookie()),
        )
        log.debug("security_client_http_session_opened", base_url=self._base_url)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        """
        Close the underlying httpx.Client and release the connection pool.

        Called by the engine's 'with' block after Phase 6 (Teardown) completes,
        or immediately if an unhandled exception propagates out of the block.
        Does not suppress exceptions (returns None, which is falsy).
        """
        if self._http_client is not None:
            self._http_client.close()
            self._http_client = None
            log.debug("security_client_http_session_closed")

    # ------------------------------------------------------------------
    # Public request interface
    # ------------------------------------------------------------------

    @property
    def origin(self) -> str:
        """Scheme, host and port of the base URL, without its path (request's `origin`)."""
        parts = urllib.parse.urlsplit(self._base_url)
        return f"{parts.scheme}://{parts.netloc}"

    def request(
        self,
        method: str,
        path: str,
        test_id: str,
        headers: dict[str, str] | None = None,
        json: object | None = None,
        content: bytes | tuple[bytes, ...] | None = None,
        params: dict[str, Any] | None = None,
        origin: str | None = None,
    ) -> tuple[httpx.Response, EvidenceRecord]:
        """
        Perform an HTTP request and return the response with an evidence record.

        This is the single method that all test implementations call for every
        HTTP transaction. It enforces the full retry policy, constructs the
        EvidenceRecord, and raises SecurityClientError on non-recoverable failure.

        The caller (the test) is responsible for:
            - Deciding whether to pass the record to store.add_fail_evidence()
              or store.pin_evidence() based on the response status.
            - Never calling both methods on the same record (contract documented
              in BaseTest to prevent duplicate entries in EvidenceStore).

        Redirect behavior: if the server responds with 3xx, the response is
        returned as-is with the 3xx status code. The test observes the redirect
        and can record it as evidence if relevant to the security guarantee
        under test (e.g., Test 1.5 verifies that HTTP redirects to HTTPS).

        Args:
            method: HTTP method, case-insensitive. Normalized to uppercase.
            path: API path relative to base_url. Must start with "/".
                  Example: "/api/v1/users/me".
            test_id: The test_id of the calling test (e.g., "1.2").
                     Used to generate the EvidenceRecord.record_id.
            headers: Optional request headers. If an Authorization header is
                     present, its value appears as "[REDACTED]" in the
                     EvidenceRecord (enforced by EvidenceRecord's validator).
            json: Optional request body, serialized to JSON by httpx.
                  Mutually exclusive with content.
            content: Optional raw request body: bytes, sent with its
                     Content-Length; or a tuple of chunks, sent with
                     Transfer-Encoding: chunked and no length (a tuple, not an
                     iterator, so that a retry sends it again). Mutually
                     exclusive with json.
            params: Optional query string parameters.
            origin: Another scheme, host and port to send this path to, e.g.
                    "http://10.0.0.7:3000", instead of the target's base_url.
                    Only a test whose question is about a second address uses
                    it (test 0.4, whether a backend answers without the
                    gateway); the record keeps the address actually asked, and
                    the TLS settings of this client apply to it as they do to
                    the target.

        Returns:
            Tuple of (httpx.Response, EvidenceRecord).
            The EvidenceRecord captures the full transaction including the
            redacted Authorization header and the truncated response body.

        Raises:
            SecurityClientError: If the request fails after all retry attempts
                due to a transport-layer error (connection refused, timeout,
                protocol error). NOT raised for 4xx or 5xx HTTP responses:
                those are valid responses returned normally.
            RuntimeError: If called outside of a 'with' block (i.e., before
                __enter__ or after __exit__). This is a programming error in
                the caller, not a security assessment error.
        """
        if self._http_client is None:
            raise RuntimeError(
                "SecurityClient.request() called outside of a 'with' block. "
                "The HTTP session is not open. Use 'with SecurityClient(...) as client'."
            )

        method_upper = method.strip().upper()
        if not path.startswith("/"):
            raise ValueError(
                f"Request path must start with '/'. Got: '{path}'. "
                "Provide an absolute path relative to base_url."
            )
        if origin is not None and not _ORIGIN_PATTERN.match(origin):
            raise ValueError(
                f"Request origin must be 'scheme://host[:port]' with no path. Got: '{origin}'."
            )
        target_url = f"{origin}{path}" if origin else path
        as_written = _path_as_written(path, "" if origin else self._base_path)
        display_url = f"{origin or self._base_url}{path}"
        if params:
            # The query belongs to what was asked (a credential placed in the
            # query, test 1.1's malformed ones), so the record shows it. Each value
            # is redacted before it is written, and the query is not encoded, so
            # that a registered secret is matched as it is: an encoded token would
            # escape the redaction.
            shown = "&".join(
                f"{name}={self._secrets.redact(str(value))}" for name, value in params.items()
            )
            display_url = f"{display_url}{'&' if '?' in path else '?'}{shown}"

        record_id = self._next_record_id(test_id)
        timestamp = datetime.now(UTC)

        bound_log = log.bind(
            test_id=test_id,
            record_id=record_id,
            method=method_upper,
            path=path,
        )
        bound_log.debug("security_client_request_starting")

        # Measure wall-clock time for the entire attempt sequence,
        # including retry waits. Used only for diagnostic logging.
        wall_start = time.monotonic()

        def failed_record(transport_error: TransportError) -> EvidenceRecord:
            """The record of this request without a response, for SecurityClientError."""
            return self._keep(
                test_id,
                self._build_failed_record(
                    record_id=record_id,
                    timestamp=timestamp,
                    method=method_upper,
                    display_url=display_url,
                    request_headers=headers or {},
                    request_json=json,
                    transport_error=transport_error,
                    elapsed_ms=(time.monotonic() - wall_start) * 1000.0,
                ),
            )

        response, attempt_count = self._execute_with_retry(
            method=method_upper,
            path=target_url,
            display_url=display_url,
            headers=headers or {},
            json=json,
            content=content,
            params=params,
            as_written=as_written,
            bound_log=bound_log,
            failed_record=failed_record,
        )

        wall_elapsed_ms = (time.monotonic() - wall_start) * 1000.0

        bound_log.debug(
            "security_client_request_completed",
            status_code=response.status_code,
            attempt_count=attempt_count,
            elapsed_ms=round(wall_elapsed_ms, 2),
        )

        record = self._build_evidence_record(
            record_id=record_id,
            timestamp=timestamp,
            method=method_upper,
            display_url=display_url,
            request_headers=headers or {},
            request_json=json,
            response=response,
            elapsed_ms=wall_elapsed_ms,
        )

        return response, self._keep(test_id, record)

    def collect_requests_of(self, test_id: str) -> None:
        """
        Start keeping every record built for one test, until collected_requests().

        The engine calls it before a test runs: a test lists the requests it
        judges or marks as steps, and the engine adds the ones it did not, so that
        the report's transaction log holds every request sent to the target.
        Requests of another id (the login, the reference responses) are not kept.

        Args:
            test_id: The test about to run.
        """
        self._collecting_for = test_id
        self._collected = []

    def collected_requests(self) -> list[EvidenceRecord]:
        """
        Stop collecting and return the records built for the test, in the order sent.

        Returns:
            Every record of the test given to collect_requests_of(), responses and
            transport failures alike; empty when nothing was being collected.
        """
        records = self._collected
        self._collecting_for = None
        self._collected = []
        return records

    def _keep(self, test_id: str, record: EvidenceRecord) -> EvidenceRecord:
        """Keep a record when it belongs to the test being collected; return it unchanged."""
        with self._lock:
            if test_id == self._collecting_for:
                self._collected.append(record)
        return record

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _next_record_id(self, test_id: str) -> str:
        """
        Generate the next sequential record ID for the given test_id.

        Format: '{test_id}_{counter:03d}', e.g. '1.2_001', '1.2_002'.
        The counter is per-test_id and increments monotonically within
        a pipeline run. This ensures that record IDs are unique across
        the entire evidence store without requiring a global UUID generator.

        Args:
            test_id: The test ID of the calling test.

        Returns:
            A string record ID unique within this pipeline run.
        """
        with self._lock:
            current = self._sequence_counters.get(test_id, 0) + 1
            self._sequence_counters[test_id] = current
        return f"{test_id}_{current:03d}"

    def _execute_with_retry(
        self,
        method: str,
        path: str,
        display_url: str,
        headers: dict[str, str],
        json: object | None,
        content: bytes | tuple[bytes, ...] | None,
        params: dict[str, Any] | None,
        as_written: bytes | None,
        bound_log: structlog.BoundLogger,
        failed_record: Callable[[TransportError], EvidenceRecord],
    ) -> tuple[httpx.Response, int]:
        """
        Execute the HTTP request with tenacity retry on transient errors.

        Retry policy:
            - Condition: only on RETRYABLE_EXCEPTIONS (transport errors).
              httpx.HTTPStatusError is NOT retried: 4xx and 5xx responses
              are valid and must reach the test unchanged.
            - Wait: exponential backoff with jitter.
              Formula: min(wait_max, wait_min * 2^(attempt-1)) + random(0, jitter)
            - Stop: after max_retry_attempts total attempts.

        The attempt_count returned is used for diagnostic logging and for
        populating SecurityClientError.attempt_count if all retries fail.

        Args:
            method: Uppercase HTTP method.
            path: The URL given to httpx: a path relative to base_url, or the
                  whole URL when the caller asked for another origin.
            display_url: The address asked, for the messages and the record.
            headers: Request headers (may be empty dict).
            json: Optional JSON body.
            content: Optional raw body bytes.
            params: Optional query parameters.
            as_written: The request target to send instead of httpx's, for a
                        path httpx would rewrite (_path_as_written); None for
                        any other path.
            bound_log: Logger with test_id and record_id already bound.
            failed_record: Builds the record of the request without a response,
                           attached to SecurityClientError.

        Returns:
            Tuple of (httpx.Response, int) where int is the attempt count.

        Raises:
            SecurityClientError: After all retry attempts are exhausted.
        """
        assert self._http_client is not None  # Guarded by request() before call.

        attempt_count: int = 0

        try:
            for attempt in Retrying(
                retry=retry_if_exception(lambda exc: _may_retry(exc, method)),
                stop=stop_after_attempt(self._max_retry_attempts),
                wait=wait_exponential_jitter(
                    initial=self._retry_wait_min,
                    max=self._retry_wait_max,
                    jitter=self._retry_jitter,
                ),
                reraise=False,
            ):
                with attempt:
                    attempt_count += 1
                    if attempt_count > 1:
                        bound_log.warning(
                            "security_client_retrying_request",
                            attempt_number=attempt_count,
                            max_attempts=self._max_retry_attempts,
                        )

                    response = self._http_client.request(
                        method=method,
                        url=path,
                        headers=headers,
                        json=json,
                        content=content,
                        params=params,
                        extensions=(
                            {_PATH_AS_WRITTEN: as_written} if as_written is not None else None
                        ),
                    )
                    # httpx does not raise on 4xx/5xx by default.
                    # We do NOT call response.raise_for_status() here:
                    # error status codes are valid responses for security tests.
                    return response, attempt_count

        except httpx.ConnectError as exc:
            # Not transient (see _is_transient): a TLS failure, reported once.
            reason = certificate_failure(exc, TARGET_TLS) or str(exc)
            bound_log.error("security_client_tls_failure", detail=reason)
            raise SecurityClientError(
                message=f"HTTP {method} {path}: {reason}",
                method=method,
                url=display_url,
                status_code=None,
                attempt_count=attempt_count,
                record=failed_record(TransportError.TLS_ERROR),
            ) from exc
        except _MAY_HAVE_BEEN_APPLIED as exc:
            # Reached only for a method that is not idempotent (POST, PATCH):
            # the request may already have been applied, so it is not sent
            # again (_may_retry) and the failure is reported as it is.
            bound_log.error(
                "security_client_not_retried_method_not_idempotent",
                attempt_count=attempt_count,
                error=str(exc),
            )
            raise SecurityClientError(
                message=(
                    f"HTTP {method} {path} failed: {exc}. Not sent again: {method} is not "
                    "idempotent (RFC 9110 section 9.2.2) and the request may already have been "
                    "applied on the target."
                ),
                method=method,
                url=display_url,
                status_code=None,
                attempt_count=attempt_count,
                record=failed_record(transport_error_of(exc)),
            ) from exc
        except httpx.RequestError as exc:
            # Every other failure of the request itself (a connection reset is a
            # ReadError, then WriteError, CloseError, LocalProtocolError,
            # ProxyError, UnsupportedProtocol, a body that cannot be decoded):
            # not retried, and reported with its record like the failures above
            # instead of escaping raw, which a test would not catch (rule 4).
            bound_log.error("security_client_request_failed", error=str(exc))
            raise SecurityClientError(
                message=f"HTTP {method} {path} failed: {exc}",
                method=method,
                url=display_url,
                status_code=None,
                attempt_count=attempt_count,
                record=failed_record(transport_error_of(exc)),
            ) from exc
        except RetryError as retry_exc:
            # All attempts exhausted. Extract the last underlying exception
            # for structured error reporting.
            last_exc = retry_exc.last_attempt.exception()
            last_exc_str = str(last_exc) if last_exc else "unknown transport error"

            bound_log.error(
                "security_client_all_retries_exhausted",
                attempt_count=attempt_count,
                max_attempts=self._max_retry_attempts,
                last_exception=last_exc_str,
            )

            raise SecurityClientError(
                message=(
                    f"HTTP {method} {path} failed after {attempt_count} attempt(s). "
                    f"Last error: {last_exc_str}"
                ),
                method=method,
                url=display_url,
                status_code=None,
                attempt_count=attempt_count,
                record=failed_record(transport_error_of(last_exc)),
            ) from retry_exc

        # Unreachable: Retrying either returns or raises RetryError.
        # The type checker requires an explicit raise to satisfy the return type.
        raise SecurityClientError(
            message=f"HTTP {method} {path} failed: unexpected retry loop exit.",
            method=method,
            url=display_url,
        )

    def _build_failed_record(
        self,
        record_id: str,
        timestamp: datetime,
        method: str,
        display_url: str,
        request_headers: dict[str, str],
        request_json: object | None,
        transport_error: TransportError,
        elapsed_ms: float,
    ) -> EvidenceRecord:
        """
        Construct the EvidenceRecord of a request that got no response.

        The request side is recorded and redacted exactly as in
        _build_evidence_record(); the response side is empty, with the
        transport error that explains it.

        Args:
            record_id:       Pre-generated unique ID for this record.
            timestamp:       UTC timestamp of when the request was dispatched.
            method:          Uppercase HTTP method.
            path:            Absolute API path.
            request_headers: Headers sent with the request (pre-redaction).
            request_json:    JSON body sent, or None.
            transport_error: Why no response arrived.
            elapsed_ms:      Wall-clock duration of every attempt, retry waits included.

        Returns:
            An EvidenceRecord with response_status_code None.
        """
        request_body_str: str | None = None
        if request_json is not None:
            try:
                request_body_str = json.dumps(request_json, ensure_ascii=False)
            except (TypeError, ValueError):
                request_body_str = str(request_json)
        redact = self._secrets.redact
        return EvidenceRecord(
            record_id=record_id,
            timestamp_utc=timestamp,
            request_method=method,
            request_url=redact(display_url),
            request_headers={
                name: self._secrets.redact_header(name, str(value))
                for name, value in request_headers.items()
            },
            request_body=redact(request_body_str) if request_body_str is not None else None,
            response_status_code=None,
            transport_error=transport_error,
            response_headers={},
            response_body=None,
            is_pinned=False,
            elapsed_ms=round(elapsed_ms, 2),
        )

    def _build_evidence_record(
        self,
        record_id: str,
        timestamp: datetime,
        method: str,
        display_url: str,
        request_headers: dict[str, str],
        request_json: object | None,
        response: httpx.Response,
        elapsed_ms: float | None = None,
    ) -> EvidenceRecord:
        """
        Construct an EvidenceRecord from a completed HTTP transaction.

        The Authorization header is redacted by EvidenceRecord's field_validator,
        not here. This separation of concerns means that even if a future caller
        bypasses _build_evidence_record and constructs a record directly,
        the redaction is still enforced at the model level.

        The response body is read as text. If the response content is binary
        (e.g., a PDF or image), the decode will use the response's declared
        charset with 'replace' error handling to avoid UnicodeDecodeError.
        Truncation to _EVIDENCE_RECORD_BODY_MAX_CHARS (defined in core/models/http.py)
        is enforced by EvidenceRecord's field_validator.

        The request body is reconstructed from the json argument as a string.
        Raw bytes bodies (content parameter) are not included in the record
        to avoid base64-encoding binary payloads into evidence.json.

        Args:
            record_id: Pre-generated unique ID for this record.
            timestamp: UTC timestamp of when the request was dispatched.
            method: Uppercase HTTP method.
            path: Absolute API path.
            request_headers: Headers sent with the request (pre-redaction).
            request_json: JSON body sent, or None.
            response: The httpx.Response object from the completed request.
            elapsed_ms: Wall-clock duration of the full attempt sequence
                        (including retry waits) in milliseconds, measured by
                        request() via time.monotonic(). Written directly into
                        EvidenceRecord.elapsed_ms and auto-inherited by
                        TransactionSummary.from_evidence_record(), so the
                        Audit Trail Duration column is populated without
                        requiring explicit duration_ms arguments in tests.
                        None only when called from outside request() (e.g.,
                        teardown helpers or test fixtures).

        Returns:
            A fully populated EvidenceRecord instance.
        """
        # Reconstruct request body string for the record.
        request_body_str: str | None = None
        if request_json is not None:
            try:
                request_body_str = json.dumps(request_json, ensure_ascii=False)
            except (TypeError, ValueError):
                request_body_str = str(request_json)

        # Read response body as text, replacing undecodable bytes.
        try:
            response_body_str: str | None = response.text
        except UnicodeDecodeError as exc:
            log.debug(
                "security_client_response_body_decode_failed",
                record_id=record_id,
                exc_type=type(exc).__name__,
            )
            response_body_str = "[Binary or undecodable response body]"

        # Normalize response headers to lowercase string dict.
        response_headers_normalized: dict[str, str] = {
            key.lower(): str(value) for key, value in response.headers.items()
        }

        full_url = display_url

        # Every Set-Cookie redacted one by one (RFC 6265: they cannot be folded
        # into one value; httpx folds them in its mapping, and redacting the
        # folded value would hide only the first cookie). The mapping's
        # set-cookie entry is rebuilt from the redacted list.
        set_cookies = [
            self._secrets.redact_header(SET_COOKIE_HEADER, value)
            for value in response.headers.get_list(SET_COOKIE_HEADER)
        ]
        headers = {
            name: self._secrets.redact_header(name, value)
            for name, value in response_headers_normalized.items()
            if name != SET_COOKIE_HEADER
        }
        if set_cookies:
            headers[SET_COOKIE_HEADER] = _FOLDED_HEADER_SEPARATOR.join(set_cookies)

        # Redaction at capture (src/core/redaction.py): credential headers and
        # every secret already registered never reach the evidence files.
        # Secrets learned later are redacted again in Phase 7.
        redact = self._secrets.redact
        return EvidenceRecord(
            record_id=record_id,
            timestamp_utc=timestamp,
            request_method=method,
            request_url=redact(full_url),
            request_headers={
                name: self._secrets.redact_header(name, str(value))
                for name, value in request_headers.items()
            },
            request_body=redact(request_body_str) if request_body_str is not None else None,
            response_status_code=response.status_code,
            response_headers=headers,
            response_set_cookies=set_cookies,
            response_body=redact(response_body_str) if response_body_str is not None else None,
            is_pinned=False,
            elapsed_ms=round(elapsed_ms, 2) if elapsed_ms is not None else None,
        )
