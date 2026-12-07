"""
src/tests/domain_0/test_0_4_backend_without_the_gateway.py

Test 0.4: guarantee "a backend the gateway routes to answers only through the
gateway".

A backend that answers directly is reachable without any of the gateway's
policies, so every guarantee the other tests verify through the gateway can be
skipped. NIST SP 800-228 section 4.1 says it: a gateway at the perimeter "can
be bypassed (e.g., via an attacker pivoting inside the perimeter), which in
turn bypasses the policy checks that are enforced by that gateway".

One sub-test, backend_addresses. For every backend the gateway declares, these
candidate addresses are tried:

    the declared address      what the operator configured, as the gateway
                              states it (a Kong Upstream target or Service
                              host, "forgejo:3000"; an APISIX node, by name
                              from the Admin API or, for a health-checked
                              upstream, already resolved by the Control API,
                              "172.21.0.4:3000"), and the addresses the gateway
                              states it resolved it to (a Kong Upstream
                              target, "172.22.0.3:3000"), declared as well;
    the target's own host      with that backend's port ("localhost:8443" and
    with the backend's port   "forgejo:3000" give "localhost:3000"): the common
                              case of a backend whose port is published on the
                              same machine as the gateway. Derived from what the
                              gateway says, not configured (rule 5).

The two are judged differently: at a port of the target's host another service
may listen (with the three labs running, "localhost:8000", the host and the
port of crAPI's workshop backend, answers with another lab's gateway, not that
backend). An HTTP answer at a port of the target's host is therefore
evidence only when it is the same answer the gateway gives for the same path;
an answer at the address the gateway itself declares is evidence either way,
because the gateway is what says the backend is there.

What the verdict is worth. It holds for the network the run started from and
says so: a name that does not resolve proves nothing about isolation, it only
says the tool is not on that network. The name is resolved by the test before
the request, because a client transport error cannot tell a refused connection
from a name that does not exist, and that difference is the whole difference
between "the backend refuses us" and "we are not there to ask".

The comparison needs a backend that is up. When the gateway answers the probe
path that its backend is unavailable (502, 503, 504), a refused connection at
the backend's address cannot be told from a backend that is down, so nothing
is tried and the sub-test records NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE instead
of a PASS.

Dependency rule: imports from stdlib, structlog and src.core, plus
src.tests.base.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

import structlog

from src.core.assessment_test import CONCEPT_NOT_ACCESSIBLE, category_of
from src.core.client import SecurityClient
from src.core.context import TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.exceptions import SecurityClientError
from src.core.gateway.base import CONCEPT_TARGET_HEALTH
from src.core.gateway.concepts import ConceptStatus
from src.core.models import (
    Confidence,
    EvidenceRecord,
    Finding,
    Outcome,
    Reference,
    ResponseCategory,
    Standard,
    TestResult,
    TestStrategy,
    TransportError,
)
from src.core.references import Fingerprint, fingerprint_of
from src.core.test_metadata import DecisiveAnswer, Effect, Need, OracleCase, TestInfo
from src.tests.base import BaseTest

# The port a URL without one is on, by scheme (RFC 9110 sections 4.2.1, 4.2.2).
_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

log: structlog.BoundLogger = structlog.get_logger(__name__)

# The single sub-test.
_SUB_ADDRESSES: str = "backend_addresses"

# The schemes tried at a candidate address, in order: a backend behind a
# gateway usually speaks plain HTTP, and the second try is for one that does
# not (the first attempt then fails on TLS or on the protocol). Each attempt
# uses the run's own timeouts (target.timeouts, through the client).
_SCHEMES: tuple[str, ...] = ("http", "https")

# The transport errors that mean nothing was listening: the name had already
# been resolved, so the connection was refused or timed out.
_UNREACHABLE: frozenset[TransportError] = frozenset(
    {TransportError.CONNECTION_FAILED, TransportError.TIMEOUT}
)

# The transport errors that mean something was listening but its answer could
# not be read.
_SPOKE_BUT_UNREAD: frozenset[TransportError] = frozenset(
    {TransportError.TLS_ERROR, TransportError.PROTOCOL_ERROR}
)

# Details of the cases the first rule of the sub-test did not name.
_NOT_ROUTED: str = "PROBE_NOT_ROUTED"
_ANSWER_UNREAD: str = "ANSWER_UNREAD"
_REFUSES_DIRECT: str = "BACKEND_REFUSES_DIRECT"

_REFERENCES: tuple[Reference, ...] = (
    Reference(standard=Standard.OWASP_API_TOP10, id="API8:2023"),
    Reference(standard=Standard.NIST_SP, id="800-228", section="4.1"),
)
# Host names that always mean the machine asking.
_LOCAL_NAMES: frozenset[str] = frozenset({"localhost", "localhost.localdomain"})
# The gateway's own refusal of the probe: a direct answer cannot be compared with it.
_REFUSED: frozenset[ResponseCategory] = frozenset(
    {ResponseCategory.UNAUTHENTICATED, ResponseCategory.FORBIDDEN}
)

_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        when="an address the gateway declares for a backend answers with the status, media type "
        "and body shape the gateway gives for the path",
        outcome=Outcome.VIOLATION,
        detail="BACKEND_ANSWERS_DIRECTLY",
        confidence=Confidence.CERTAIN,
    ),
    OracleCase(
        when="the same, at the derived address (the target's host, the backend's port): it assumes "
        "that port is not another listener of the gateway itself",
        outcome=Outcome.VIOLATION,
        detail="BACKEND_ANSWERS_DIRECTLY",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        when="an address the gateway declares answers unlike the gateway, or opens a connection "
        "whose answer cannot be read",
        outcome=Outcome.VIOLATION,
        detail="ADDRESS_ANSWERS_DIRECTLY",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        when="a declared address refuses or times out, or the derived one does after the "
        "declared one did",
        outcome=Outcome.ENFORCED,
        detail="BACKEND_UNREACHABLE",
    ),
    OracleCase(
        when="the derived address (the target's host, the backend's port) refuses, but no "
        "declared address of that backend refused",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="DERIVED_REFUSAL_ONLY",
    ),
    OracleCase(
        when="the probe path through the gateway gets the gateway's own no-route answer: nothing "
        "to compare a direct answer with (another gateway instance would answer the same)",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_NOT_ROUTED,
    ),
    OracleCase(
        when="a declared address fails the TLS handshake: a backend that requires the gateway's "
        "client certificate, or one whose certificate this run cannot verify (not told apart)",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_ANSWER_UNREAD,
    ),
    OracleCase(
        when="a declared address answers `401` or `403` where the gateway serves the path: it "
        "asks a direct caller for what only the gateway carries",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_REFUSES_DIRECT,
    ),
    OracleCase(
        when="the derived address answers unlike the gateway: another service",
        outcome=Outcome.NOT_APPLICABLE,
        detail="ANOTHER_SERVICE",
    ),
    OracleCase(
        when="the derived address answers, and the gateway itself refused the probe (`401`, "
        "`403`): the two cannot be compared",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="GATEWAY_REFUSED_PROBE",
    ),
    OracleCase(
        when="a declared address is a loopback or link-local one: it means the gateway's own "
        "host, not reachable from here",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="GATEWAY_LOCAL_ADDRESS",
    ),
    OracleCase(
        when="the candidate's name does not resolve where the run started",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="ADDRESS_NOT_RESOLVABLE",
    ),
    OracleCase(
        when="a declared address has no port",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="ADDRESS_WITHOUT_PORT",
    ),
    OracleCase(
        when="the gateway states no backend address",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="NO_BACKEND_ADDRESS",
    ),
    OracleCase(
        when="the specification declares no `GET` path without parameters",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="NO_PROBE_PATH",
    ),
    OracleCase(
        when="the gateway's adapter does not read its backends' targets",
        outcome=Outcome.NOT_APPLICABLE,
        detail="ADDRESSES_NOT_SUPPORTED",
    ),
    OracleCase(
        sub_test=_SUB_ADDRESSES,
        when="the gateway has its backends' targets, and they could not be read",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=CONCEPT_NOT_ACCESSIBLE,
    ),
)


class Candidate:
    """One address to try, and what counts as evidence there."""

    def __init__(self, backend: str, host: str, port: int, *, declared: bool) -> None:
        """
        Build a candidate address.

        Args:
            backend:  The backend's name as the gateway calls it.
            host:     The host or address to ask.
            port:     The port to ask.
            declared: True when the gateway states this address itself; False
                      when it is the target's own host with the backend's port.
        """
        self.backend = backend
        self.host = host
        self.port = port
        self.declared = declared

    @property
    def address(self) -> str:
        """The address as it is written in the result."""
        return f"{self.host}:{self.port}"


class Test04BackendWithoutTheGateway(BaseTest):
    """Test 0.4 -- whether a backend answers without passing through the gateway."""

    info = TestInfo(
        id="0.4",
        name="Backend Reachable Without the Gateway",
        priority=0,
        strategy=TestStrategy.WHITE_BOX,
        cwe="CWE-420",
        references=_REFERENCES,
        tags=("inventory", "gateway-routing"),
        needs=(Need.GATEWAY,),
        effect=Effect.READ_ONLY,
        sub_tests=(_SUB_ADDRESSES,),
        oracle=_ORACLE,
        decisive_answers=(
            DecisiveAnswer(
                category=ResponseCategory.SERVER_ERROR,
                reason=(
                    "a `500` through the gateway is the backend's own answer: a direct answer is "
                    "matched against it like any other."
                ),
            ),
        ),
    )

    def execute(
        self,
        target: TargetContext,
        context: TestContext,
        client: SecurityClient,
        store: EvidenceStore,
    ) -> TestResult:
        """
        Ask the same documented path through the gateway and at every backend address.

        Args:
            target:  The run's target (surface, gateway, base URL).
            context: The run's context (unused: the comparison is the test's
                     own request through the gateway).
            client:  The run's HTTP client.
            store:   The test's evidence store.

        Returns:
            self._finish(), self._skip() without an attack surface, or
            self._error(exc).
        """
        try:
            missing = self._requires_attack_surface(target)
            if missing is not None:
                return missing
            probe_path = _probe_path(target)
            if probe_path is None:
                self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, "NO_PROBE_PATH")
                return self._finish()
            through = self._through_gateway(client, store, probe_path)
            # The comparison must be the backend's own answer: one that says
            # nothing (the gateway's 503, its 429, no answer) leaves nothing to
            # match a direct answer against.
            uninformative = self._uninformative(through, _SUB_ADDRESSES)
            if through is None or uninformative is not None:
                reason = uninformative or ResponseCategory.NO_RESPONSE.value
                if through is None:
                    self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, reason)
                else:
                    self._judge(through, store, _SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, reason)
                return self._finish()
            refusal = context.references.gateway_refusal()
            if refusal.reliable and fingerprint_of(through) == refusal.fingerprint:
                # The probe path is not routed: through the gateway it gets the gateway's own
                # no-route answer, which any other instance of the gateway would give too.
                self._judge(through, store, _SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, _NOT_ROUTED)
                return self._finish()
            candidates = self._candidates(target, store)
            if candidates is None:
                return self._finish()
            if not candidates:
                self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, "NO_BACKEND_ADDRESS")
                return self._finish()
            refused: set[str] = set()
            for candidate in candidates:
                self._try(client, store, candidate, (probe_path, through), refused)
            return self._finish()
        except SecurityClientError as exc:
            return self._error(exc)

    # ------------------------------------------------------------------
    # What the gateway answers, as the comparison
    # ------------------------------------------------------------------

    def _through_gateway(
        self, client: SecurityClient, store: EvidenceStore, probe_path: str
    ) -> EvidenceRecord | None:
        """
        Ask the probe path through the gateway, as the answer to compare with.

        Args:
            client:     The run's HTTP client.
            store:      The evidence store.
            probe_path: The documented path asked.

        Returns:
            The record, or None when the target itself did not answer.
        """
        try:
            _response, record = client.request("GET", probe_path, test_id=self.info.id)
        except SecurityClientError as exc:
            if exc.record is not None:
                self._step(exc.record)
            return None
        self._step(record)
        return record

    # ------------------------------------------------------------------
    # The candidate addresses
    # ------------------------------------------------------------------

    def _candidates(self, target: TargetContext, store: EvidenceStore) -> list[Candidate] | None:
        """
        The addresses to try, from what the gateway declares.

        Args:
            target: The run's target (gateway, base URL).
            store:  The evidence store.

        Returns:
            The candidates, or None when the gateway could not be read (the
            judgement is already recorded).
        """
        gateway = target.gateway
        assert gateway is not None  # noqa: S101 -- Need.GATEWAY, checked by the engine
        answer = gateway.target_health()
        self._record_gateway_concept(target, store, CONCEPT_TARGET_HEALTH, answer)
        if answer.status == ConceptStatus.NOT_SUPPORTED:
            self._record(_SUB_ADDRESSES, Outcome.NOT_APPLICABLE, "ADDRESSES_NOT_SUPPORTED")
            return None
        if answer.status != ConceptStatus.READ:
            # The shared rule of a concept not accessible.
            self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, CONCEPT_NOT_ACCESSIBLE)
            return None
        own = urlsplit(str(target.base_url))
        own_host = own.hostname or ""
        # A base URL without a port is on its scheme's default (RFC 3986 section
        # 3.2.3): the gateway answers there, and must not be asked as a backend.
        own_port = own.port or _DEFAULT_PORTS.get(own.scheme)
        candidates: list[Candidate] = []
        seen: set[tuple[str, int]] = set()
        for item in answer.items:
            parsed = _host_port(item.target)
            if parsed is None:
                self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, "ADDRESS_WITHOUT_PORT")
                continue
            host, port = parsed
            if _local(host):
                # 127.0.0.1 or localhost in the gateway's configuration is the
                # gateway's own host (a sidecar), and here it would be the
                # tool's: asking it says nothing.
                self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, "GATEWAY_LOCAL_ADDRESS")
                continue
            # The addresses the gateway states it resolved the target to (Kong
            # gives the name and, apart, its IP) are declared too: the gateway
            # says the backend is there. They come before the derived address,
            # which is judged against the declared ones (_judge_candidate).
            resolved = [
                r
                for r in (_host_port(a) for a in item.resolved)
                if r is not None and not _local(r[0])
            ]
            options = [(host, port, True), *((h, p, True) for h, p in resolved)]
            options.append((own_host, port, False))
            for candidate_host, candidate_port, declared in options:
                if not candidate_host:
                    continue
                if (candidate_host, candidate_port) == (own_host, own_port):
                    # The target itself: that is the gateway, not a way around it.
                    continue
                if (candidate_host, candidate_port) in seen:
                    continue
                seen.add((candidate_host, candidate_port))
                candidates.append(
                    Candidate(item.backend, candidate_host, candidate_port, declared=declared)
                )
        return candidates

    # ------------------------------------------------------------------
    # One candidate address
    # ------------------------------------------------------------------

    def _try(
        self,
        client: SecurityClient,
        store: EvidenceStore,
        candidate: Candidate,
        probe: tuple[str, EvidenceRecord],
        refused: set[str],
    ) -> None:
        """
        Resolve a candidate address, ask it the probe path and judge the answer.

        Args:
            client:    The run's HTTP client.
            store:     The evidence store.
            candidate: The address to try.
            probe:     The documented path asked, and what it answered through
                       the gateway.
            refused:   The backends whose declared address refused the
                       connection; filled here (_judge_candidate).
        """
        probe_path, through = probe
        if not _resolves(candidate.host, candidate.port):
            self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, "ADDRESS_NOT_RESOLVABLE")
            log.info(
                "test_0_4_address_not_resolvable",
                backend=candidate.backend,
                address=candidate.address,
            )
            return
        record: EvidenceRecord | None = None
        for scheme in _SCHEMES:
            origin = f"{scheme}://{candidate.address}"
            try:
                _response, record = client.request(
                    "GET", probe_path, test_id=self.info.id, origin=origin
                )
            except SecurityClientError as exc:
                if exc.record is None:
                    raise
                record = exc.record
                if record.transport_error in _SPOKE_BUT_UNREAD:
                    continue
            break
        if record is None:
            self._record(_SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, ResponseCategory.NO_RESPONSE.value)
            return
        self._judge_candidate(store, candidate, record, through, refused)

    def _judge_candidate(
        self,
        store: EvidenceStore,
        candidate: Candidate,
        record: EvidenceRecord,
        through: EvidenceRecord,
        refused: set[str],
    ) -> None:
        """
        Say what one candidate's answer means for the guarantee.

        A refusal at the derived address (the target's host with the backend's
        port) counts only when the declared address refused too: alone it says
        the port is not published on the gateway's host, not that the backend
        is out of reach (on the Kong labs the declared names do not
        resolve from the run host and the backends answer at their resolved
        addresses, so the derived refusals alone would give a false PASS).

        Args:
            store:     The evidence store.
            candidate: The address tried.
            record:    Its answer, or the record of the failed attempt.
            through:   What the same path answered through the gateway.
            refused:   The backends whose declared address refused; the
                       declared candidates come first (_candidates).
        """
        failure = record.transport_error
        if failure in _UNREACHABLE:
            if candidate.declared:
                refused.add(candidate.backend)
            elif candidate.backend not in refused:
                self._judge(
                    record,
                    store,
                    _SUB_ADDRESSES,
                    Outcome.NOT_VERIFIABLE,
                    "DERIVED_REFUSAL_ONLY",
                )
                return
            self._judge(record, store, _SUB_ADDRESSES, Outcome.ENFORCED, "BACKEND_UNREACHABLE")
            return
        if failure == TransportError.TLS_ERROR and candidate.declared:
            # A TLS failure is a backend that refuses a client without the gateway's
            # certificate (mutual TLS), or one whose certificate this run cannot verify: the
            # record keeps no reason, so it is not told which (NIST SP 800-228 section 4.1
            # names the first as the mitigation).
            self._judge(record, store, _SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, _ANSWER_UNREAD)
            return
        if failure is not None and candidate.declared:
            self._judge(
                record,
                store,
                _SUB_ADDRESSES,
                Outcome.VIOLATION,
                "ADDRESS_ANSWERS_DIRECTLY",
                self._finding(candidate, record, same=False, unread=True),
            )
            return
        if failure is not None:
            self._judge(record, store, _SUB_ADDRESSES, Outcome.NOT_APPLICABLE, "ANOTHER_SERVICE")
            return
        same = _same_application(fingerprint_of(record), fingerprint_of(through))
        if same:
            self._judge(
                record,
                store,
                _SUB_ADDRESSES,
                Outcome.VIOLATION,
                "BACKEND_ANSWERS_DIRECTLY",
                self._finding(candidate, record, same=True, unread=False),
            )
            return
        if candidate.declared:
            if category_of(record) in _REFUSED and category_of(through) == ResponseCategory.SERVED:
                # The gateway serves the path and the backend refuses a direct caller (a 401
                # or 403): it asks for what only the gateway carries, the mitigation the
                # standard names. Whether the refusal is the gateway's proof or a credential an
                # attacker could hold is not known.
                self._judge(record, store, _SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, _REFUSES_DIRECT)
                return
            self._judge(
                record,
                store,
                _SUB_ADDRESSES,
                Outcome.VIOLATION,
                "ADDRESS_ANSWERS_DIRECTLY",
                self._finding(candidate, record, same=False, unread=False),
            )
            return
        if category_of(through) in _REFUSED:
            # The gateway refused the probe itself (its authentication): a
            # backend answering 200 at its port is not "another service" for
            # that, or the main bypass would be missed.
            self._judge(
                record, store, _SUB_ADDRESSES, Outcome.NOT_VERIFIABLE, "GATEWAY_REFUSED_PROBE"
            )
            return
        self._judge(record, store, _SUB_ADDRESSES, Outcome.NOT_APPLICABLE, "ANOTHER_SERVICE")

    def _finding(
        self,
        candidate: Candidate,
        record: EvidenceRecord,
        *,
        same: bool,
        unread: bool,
    ) -> Finding:
        """
        The finding of an address that answers without the gateway.

        Args:
            candidate: The address tried.
            record:    Its answer.
            same:      True when it answered as the gateway does for that path.
            unread:    True when it only opened a connection, its answer unread.

        Returns:
            The Finding; _judge sets its evidence_ref.
        """
        where = (
            "the address the gateway declares for it"
            if candidate.declared
            else "the target's own host with that backend's port"
        )
        if same:
            what = (
                f"it answered HTTP {record.response_status_code} with the same shape the gateway "
                "gives for the same path, so the same application answered without passing "
                "through the gateway"
            )
            if candidate.declared:
                confidence = Confidence.CERTAIN
            else:
                # Derived from the target's host: assumes that port is not another listener
                # of the gateway itself.
                what += " (assuming that port is not another listener of the gateway itself)"
                confidence = Confidence.FIRM
        elif unread:
            what = (
                f"a connection opened and the answer could not be read "
                f"({record.transport_error}), so something is listening where the gateway says "
                "the backend is"
            )
            confidence = Confidence.FIRM
        else:
            what = (
                f"it answered HTTP {record.response_status_code}, not as the gateway answers for "
                "the same path, so something is listening where the gateway says the backend is"
            )
            confidence = Confidence.FIRM
        return Finding(
            title=f"Backend answers without the gateway: {candidate.address}",
            detail=(
                f"The gateway routes to the backend '{candidate.backend}'. Asked at "
                f"{candidate.address} ({where}) from where this run started, {what}. Every "
                "policy the gateway applies (authentication, rate limiting, request signing) is "
                "attached to its routes, so a caller reaching this address skips all of them. "
                "Let the backend accept traffic only from the gateway, with a network policy or "
                "a service-level authorization rule, and have it authenticate the gateway rather "
                "than trust its position. The verdict holds for the network this run started "
                "from."
            ),
            confidence=confidence,
        )


def _probe_path(target: TargetContext) -> str | None:
    """
    The documented path asked at every address, chosen by a stated rule.

    Of the documented paths with no parameters that the specification
    declares for GET, one without a security requirement first, then the
    shortest, taking the alphabetically first of equal length so that two
    runs on one target ask the same path. A path with parameters is not
    used: filling it would ask about an object, not about the address.

    Args:
        target: The run's target (surface).

    Returns:
        The path, or None when the specification declares no such path.
    """
    surface = target.attack_surface
    if surface is None:
        return None
    gets = [e for e in surface.endpoints if e.method.upper() == "GET" and "{" not in e.path]
    if not gets:
        return None
    # One without a security requirement first: the gateway then serves it
    # rather than refusing it with its own authentication.
    return min(gets, key=lambda e: (e.requires_auth, len(e.path), e.path)).path


def _local(host: str) -> bool:
    """Whether a host is a loopback or link-local address, or a local name."""
    if host.lower() in _LOCAL_NAMES:
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return address.is_loopback or address.is_link_local


def _host_port(address: str) -> tuple[str, int] | None:
    """
    The host and port of an address the gateway states, e.g. "forgejo:3000".

    Args:
        address: The address as the gateway's concept gives it.

    Returns:
        (host, port), or None when there is no port to ask.
    """
    text = address.strip()
    if not text:
        return None
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0 or not text[closing + 1 :].startswith(":"):
            return None
        host, port_text = text[1:closing], text[closing + 2 :]
    elif ":" in text:
        host, port_text = text.rsplit(":", 1)
    else:
        return None
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not host or not 1 <= port <= 65535:
        return None
    return host, port


def _resolves(host: str, port: int) -> bool:
    """
    Whether the host has an address on the network this run started from.

    Asked before the request because a transport error cannot tell a refused
    connection from a name that does not exist, and the two mean opposite
    things for this guarantee.

    Args:
        host: The host or address.
        port: The port (the lookup is made for it).

    Returns:
        True when the name resolves.
    """
    try:
        socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    return True


def _same_application(direct: Fingerprint, through: Fingerprint) -> bool:
    """
    Whether two answers come from the same application.

    The status, the media type and the shape of the body are compared. The
    Server header is left out on purpose: a gateway sets or removes it (APISIX
    sends "APISIX", Kong on the labs sends none), so the same application
    answers with a different Server header through the gateway and without it.

    Args:
        direct:  The answer at the candidate address.
        through: The answer through the gateway.

    Returns:
        True when the two match.
    """
    return (direct.status_code, direct.content_type, direct.body_shape) == (
        through.status_code,
        through.content_type,
        through.body_shape,
    )
